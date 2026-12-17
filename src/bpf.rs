// Classic BPF, assembled for seccomp.
//
// `--seccomp FD` takes a program the caller built somewhere else, which in
// practice means linking libseccomp and running a helper before the sandbox can
// be invoked at all. A filter the sandbox builds for itself is assembled here
// instead, so that a profile costs a few hundred bytes of instructions rather
// than a shared library on the load path.
//
// This is a builder rather than a table of literal instructions because of the
// jump offsets. A classic-BPF branch carries `jt`/`jf` as single bytes counting
// instructions forward from the one after the branch, so every instruction
// inserted anywhere shifts every offset that reaches across it, and an offset
// that is wrong by one produces a program the kernel loads happily and which
// denies or permits the wrong call. Nothing about a filter is checked at
// runtime; whatever it says is what the process gets.

use crate::error::{Error, Result};

// Classic BPF opcodes, from <linux/bpf_common.h>. The libc crate carries these
// only for targets that are not Linux.
const BPF_LD: u16 = 0x00;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_JMP: u16 = 0x05;
const BPF_JEQ: u16 = 0x10;
// Unsigned "greater than or equal", which is what makes the x32 test a single
// comparison: every marked number is at or above the marker bit.
#[cfg(any(target_arch = "x86_64", test))]
const BPF_JGE: u16 = 0x30;
const BPF_K: u16 = 0x00;
const BPF_RET: u16 = 0x06;
const BPF_ALU: u16 = 0x04;
const BPF_AND: u16 = 0x50;

// Byte offsets into `struct seccomp_data`, whose first two fields are
// `int nr` and `__u32 arch`.
const NR_OFFSET: u32 = 0;
const ARCH_OFFSET: u32 = 4;
// `nr`, `arch` and `instruction_pointer` come first, the last being 64 bits.
const ARGS_OFFSET: u32 = 16;

// An AUDIT_ARCH_* value is the ELF machine number of the ABI, with a bit for
// 64-bit and a bit for little-endian. Composing it from the target's own
// properties gets x32 right for free: it runs on an x86-64 machine with 32-bit
// pointers, and AUDIT_ARCH_X32 is indeed EM_X86_64 without the 64-bit bit.
const AUDIT_ARCH_64BIT: u32 = 0x8000_0000;
const AUDIT_ARCH_LE: u32 = 0x4000_0000;

// Written with `cfg!` rather than a pair of `#[cfg]` definitions so that both
// bits are named on every target: under `#[cfg]`, the bit the target does not
// set is an unreferenced constant, and a big-endian build warns about the
// little-endian one.
const ENDIAN_BIT: u32 = if cfg!(target_endian = "little") {
    AUDIT_ARCH_LE
} else {
    0
};

const WIDTH_BIT: u32 = if cfg!(target_pointer_width = "64") {
    AUDIT_ARCH_64BIT
} else {
    0
};

// ELF machine numbers, from <elf.h>. MIPS is deliberately absent: its o32,
// n32 and n64 ABIs share one machine number and are told apart by a third flag
// this composition does not model, so a filter built here for a MIPS target
// would name the wrong ABI. Refusing to build is the only safe answer.
#[cfg(target_arch = "x86_64")]
const ELF_MACHINE: u32 = 62;
#[cfg(target_arch = "x86")]
const ELF_MACHINE: u32 = 3;
#[cfg(target_arch = "aarch64")]
const ELF_MACHINE: u32 = 183;
#[cfg(target_arch = "arm")]
const ELF_MACHINE: u32 = 40;
#[cfg(target_arch = "riscv64")]
const ELF_MACHINE: u32 = 243;
#[cfg(target_arch = "s390x")]
const ELF_MACHINE: u32 = 22;
#[cfg(target_arch = "powerpc64")]
const ELF_MACHINE: u32 = 21;
#[cfg(target_arch = "powerpc")]
const ELF_MACHINE: u32 = 20;
#[cfg(target_arch = "loongarch64")]
const ELF_MACHINE: u32 = 258;

#[cfg(not(any(
    target_arch = "x86_64",
    target_arch = "x86",
    target_arch = "aarch64",
    target_arch = "arm",
    target_arch = "riscv64",
    target_arch = "s390x",
    target_arch = "powerpc64",
    target_arch = "powerpc",
    target_arch = "loongarch64",
)))]
compile_error!(
    "no AUDIT_ARCH value is known for this target, and a seccomp filter that \
     names the wrong ABI silently filters the wrong syscalls"
);

/// The `AUDIT_ARCH_*` value naming the ABI this binary was built for.
const NATIVE_AUDIT_ARCH: u32 = ELF_MACHINE | WIDTH_BIT | ENDIAN_BIT;

/// `__X32_SYSCALL_BIT`: the marker distinguishing an x32 syscall from an
/// x86-64 one.
///
/// x86-64 kernels have a second calling convention, x32 -- 64-bit
/// instructions, 32-bit pointers -- and `syscall_get_arch` reports
/// `AUDIT_ARCH_X86_64` for it, exactly as for an ordinary 64-bit task. Only
/// the syscall number differs, by this bit. (`AUDIT_ARCH_X32` exists as a
/// constant, but nothing on x86 ever reports it to a filter.)
///
/// So an architecture check alone does not separate the two, and a rule
/// comparing an unmarked number matches none of the marked ones: every rule in
/// the filter silently fails open for a caller that sets the bit. Numbers at or
/// above it are therefore rejected outright, alongside a foreign architecture
/// and for the same reason -- the filter cannot say anything true about them.
#[cfg(target_arch = "x86_64")]
const X32_SYSCALL_BIT: u32 = 0x4000_0000;

/// How many instructions precede the first rule: the architecture load and its
/// test, plus the x32 load and its test where there is one.
const PROLOGUE: usize = if cfg!(target_arch = "x86_64") { 4 } else { 2 };

/// What the kernel does with a syscall the filter matched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Run the syscall.
    Allow,
    /// Fail the syscall with this errno, without running it.
    Errno(u16),
    /// Kill every thread in the process.
    KillProcess,
    /// Hand the syscall to whoever holds the listener, and do what they say.
    ///
    /// Only meaningful in a filter installed with
    /// `SECCOMP_FILTER_FLAG_NEW_LISTENER`; without a listener the kernel
    /// treats it as `SECCOMP_RET_KILL_PROCESS`, which is why nothing may reach
    /// for this without arranging one.
    Notify,
}

/// The `AUDIT_ARCH_*` value naming the ABI this binary was built for, which is
/// the one a filter it assembles will match.
#[must_use]
pub fn native_audit_arch() -> u32 {
    NATIVE_AUDIT_ARCH
}

/// Walk an assembled program the way the kernel would, over a `seccomp_data`
/// image, and return the `SECCOMP_RET_*` word it arrives at.
///
/// Shared with the profile tests, which need to ask what a real call would get
/// rather than which branches lead where.
#[cfg(test)]
pub(crate) fn evaluate(prog: &[libc::sock_filter], data: &[u8; 64]) -> u32 {
    let mut acc = 0u32;
    let mut at = 0;
    for _ in 0..prog.len() {
        let insn = prog[at];
        if insn.code == (BPF_RET | BPF_K) {
            return insn.k;
        }
        let step = if insn.code == (BPF_LD | BPF_W | BPF_ABS) {
            let off = usize::try_from(insn.k).expect("an offset into seccomp_data is small");
            acc = u32::from_ne_bytes(data[off..off + 4].try_into().expect("four bytes"));
            0
        } else if insn.code == (BPF_ALU | BPF_AND | BPF_K) {
            acc &= insn.k;
            0
        } else if insn.code == (BPF_JMP | BPF_JEQ | BPF_K) {
            if acc == insn.k { insn.jt } else { insn.jf }
        } else {
            // Not a fall-through default: an opcode this does not model would
            // otherwise be silently skipped, and a test would pass by walking
            // past the very instruction it was written to check.
            assert_eq!(insn.code, BPF_JMP | BPF_JGE | BPF_K, "unexpected opcode");
            if acc >= insn.k { insn.jt } else { insn.jf }
        };
        at += 1 + usize::from(step);
    }
    panic!("program ran off the end without returning");
}

impl Action {
    /// The `SECCOMP_RET_*` word this action is expressed as.
    #[must_use]
    pub fn ret_word(self) -> u32 {
        self.ret()
    }

    /// The `SECCOMP_RET_*` word this action is expressed as.
    fn ret(self) -> u32 {
        match self {
            Action::Allow => libc::SECCOMP_RET_ALLOW,
            Action::Errno(errno) => {
                libc::SECCOMP_RET_ERRNO | (u32::from(errno) & libc::SECCOMP_RET_DATA)
            }
            Action::KillProcess => libc::SECCOMP_RET_KILL_PROCESS,
            // Not in the libc crate.
            Action::Notify => 0x7fc0_0000,
        }
    }
}

/// What a syscall arriving from a foreign personality gets.
///
/// Not configurable. A filter that matched on the syscall number without
/// checking the architecture would deny the numbers it was written for while
/// permitting whatever those numbers mean in the other ABI, so a knob here
/// would be a knob for turning the check off. An older kernel that does not
/// know this action treats it as `SECCOMP_RET_KILL_THREAD`, which is still a
/// denial.
const FOREIGN_ARCH: Action = Action::KillProcess;

/// One thing the filter tests for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rule {
    /// The syscall number alone.
    Syscall { nr: u32, action: Action },
    /// The syscall number and the low word of one of its arguments, optionally
    /// under a bitmask.
    Argument {
        nr: u32,
        arg: u8,
        /// Applied to the argument before the comparison. `None` compares the
        /// argument itself.
        mask: Option<u32>,
        value: u32,
        action: Action,
    },
}

impl Rule {
    /// How many instructions this rule assembles into.
    fn length(self) -> usize {
        match self {
            // load nr, compare it
            Rule::Syscall { .. } => 2,
            // load nr, compare it, load the argument, compare that -- plus one
            // to apply the mask, where there is one.
            Rule::Argument { mask: None, .. } => 4,
            Rule::Argument { mask: Some(_), .. } => 5,
        }
    }

    /// What the rule does when it matches.
    fn action(self) -> Action {
        match self {
            Rule::Syscall { action, .. } | Rule::Argument { action, .. } => action,
        }
    }
}

/// A seccomp filter under construction.
///
/// Rules are tested in the order they were added and the first match decides;
/// a syscall matching no rule gets the default action.
#[derive(Debug, Clone)]
pub struct Filter {
    default: Action,
    rules: Vec<Rule>,
}

impl Filter {
    /// A filter that does `default` to everything.
    #[must_use]
    pub fn new(default: Action) -> Filter {
        Filter {
            default,
            rules: Vec::new(),
        }
    }

    /// Do `action` to syscall number `nr`.
    pub fn on_syscall(&mut self, nr: u32, action: Action) -> &mut Filter {
        self.rules.push(Rule::Syscall { nr, action });
        self
    }

    /// Do `action` to syscall number `nr` when its argument `arg` (counting
    /// from zero) has the low 32-bit word `value`.
    ///
    /// Only the low word is compared, and for the case this exists to serve --
    /// an `ioctl` request number -- that is not a shortcut but the correct
    /// test. The kernel declares the request as `unsigned int`, so it uses the
    /// low word and discards the rest; a filter that also demanded the high
    /// word be zero would let `0x1_0000_5412` through while the kernel went on
    /// to read it as `TIOCSTI`.
    pub fn on_syscall_argument(
        &mut self,
        nr: u32,
        arg: u8,
        value: u32,
        action: Action,
    ) -> &mut Filter {
        self.rules.push(Rule::Argument {
            nr,
            arg,
            mask: None,
            value,
            action,
        });
        self
    }

    /// Do `action` to syscall number `nr` when the low word of its argument
    /// `arg`, taken under `mask`, equals `value`.
    ///
    /// This is what makes a rule about a *field* within an argument
    /// expressible. The file type of a `mknod` mode is four bits inside it, and
    /// without a mask the only way to say "any device node" would be a rule per
    /// encodable mode, which is thousands of them and would not fit a filter.
    //
    // [spec:sandbox:req:seccomp.argument-mask]
    pub fn on_syscall_argument_masked(
        &mut self,
        nr: u32,
        arg: u8,
        mask: u32,
        value: u32,
        action: Action,
    ) -> &mut Filter {
        self.rules.push(Rule::Argument {
            nr,
            arg,
            mask: Some(mask),
            value,
            action,
        });
        self
    }

    /// Assemble the program.
    ///
    /// The architecture is loaded and compared before the syscall number is
    /// ever loaded, and a call from any other architecture is denied without
    /// consulting the rules at all.
    ///
    /// # Errors
    ///
    /// Returns an error if the filter has grown long enough that a branch
    /// would have to reach further than a single byte of offset allows.
    //
    // [spec:sandbox:req:seccomp.no-libseccomp]
    // [spec:sandbox:req:seccomp.filter-arch-check]
    pub fn build(&self) -> Result<Vec<libc::sock_filter>> {
        // One return instruction per distinct action, all of them after the
        // tests. The default comes first, so that falling off the end of the
        // rules lands on it without needing a jump.
        let mut actions = vec![self.default];
        for rule in &self.rules {
            if !actions.contains(&rule.action()) {
                actions.push(rule.action());
            }
        }
        if !actions.contains(&FOREIGN_ARCH) {
            actions.push(FOREIGN_ARCH);
        }

        // Each rule assembles into a self-contained block that starts by
        // loading what it needs, so no block has to reason about what an
        // earlier one left in the accumulator. The prologue comes first: the
        // arch load and its comparison, and on x86-64 the x32 rejection.
        let mut starts = Vec::with_capacity(self.rules.len());
        let mut at = PROLOGUE;
        for rule in &self.rules {
            starts.push(at);
            at += rule.length();
        }
        let returns_at = at;

        let mut prog = Vec::with_capacity(returns_at + actions.len());
        prog.push(stmt(BPF_LD | BPF_W | BPF_ABS, ARCH_OFFSET));
        prog.push(jump(
            BPF_JMP | BPF_JEQ | BPF_K,
            NATIVE_AUDIT_ARCH,
            0,
            reach(1, returns_at + slot(&actions, FOREIGN_ARCH))?,
        ));

        // The architecture matched, which on x86-64 still admits x32. Reject
        // anything carrying its marker before a single rule is consulted.
        //
        // [spec:sandbox:req:seccomp.x32]
        #[cfg(target_arch = "x86_64")]
        {
            prog.push(stmt(BPF_LD | BPF_W | BPF_ABS, NR_OFFSET));
            prog.push(jump(
                BPF_JMP | BPF_JGE | BPF_K,
                X32_SYSCALL_BIT,
                reach(3, returns_at + slot(&actions, FOREIGN_ARCH))?,
                0,
            ));
        }

        for (index, rule) in self.rules.iter().enumerate() {
            let start = starts[index];
            let taken = returns_at + slot(&actions, rule.action());

            match *rule {
                Rule::Syscall { nr, .. } => {
                    prog.push(stmt(BPF_LD | BPF_W | BPF_ABS, NR_OFFSET));
                    prog.push(jump(
                        BPF_JMP | BPF_JEQ | BPF_K,
                        nr,
                        reach(start + 1, taken)?,
                        0,
                    ));
                }
                Rule::Argument {
                    nr,
                    arg,
                    mask,
                    value,
                    ..
                } => {
                    let next = start + rule.length();
                    prog.push(stmt(BPF_LD | BPF_W | BPF_ABS, NR_OFFSET));
                    // A different syscall skips the argument test entirely,
                    // rather than falling into a comparison against whichever
                    // argument this rule happens to name.
                    prog.push(jump(
                        BPF_JMP | BPF_JEQ | BPF_K,
                        nr,
                        0,
                        reach(start + 1, next)?,
                    ));
                    prog.push(stmt(BPF_LD | BPF_W | BPF_ABS, argument_offset(arg)));

                    // The mask narrows the accumulator to the field the rule is
                    // about, and has to happen between the load and the
                    // comparison.
                    let compare_at = if let Some(mask) = mask {
                        prog.push(stmt(BPF_ALU | BPF_AND | BPF_K, mask));
                        start + 4
                    } else {
                        start + 3
                    };

                    prog.push(jump(
                        BPF_JMP | BPF_JEQ | BPF_K,
                        value,
                        reach(compare_at, taken)?,
                        0,
                    ));
                }
            }
        }

        for action in &actions {
            prog.push(stmt(BPF_RET | BPF_K, action.ret()));
        }

        Ok(prog)
    }
}

/// Where the low 32-bit word of syscall argument `arg` sits in
/// `struct seccomp_data`.
///
/// The arguments are six 64-bit words. A big-endian machine keeps the low half
/// of each in its second word, so the offset moves.
fn argument_offset(arg: u8) -> u32 {
    let word = ARGS_OFFSET + 8 * u32::from(arg);
    if cfg!(target_endian = "little") {
        word
    } else {
        word + 4
    }
}

/// A non-branching instruction.
fn stmt(code: u16, k: u32) -> libc::sock_filter {
    libc::sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

/// A conditional branch, taken `jt` instructions forward when it matches and
/// `jf` forward when it does not.
fn jump(code: u16, k: u32, jt: u8, jf: u8) -> libc::sock_filter {
    libc::sock_filter { code, jt, jf, k }
}

/// Where `actions` holds `action`.
fn slot(actions: &[Action], action: Action) -> usize {
    actions
        .iter()
        .position(|candidate| *candidate == action)
        .expect("every action reachable from a rule was collected first")
}

/// The branch offset that gets from the instruction at `from` to the one at
/// `to`, counting from the instruction after the branch.
fn reach(from: usize, to: usize) -> Result<u8> {
    u8::try_from(to - from - 1).map_err(|_| {
        Error::new(
            "Seccomp filter is too long: a branch would have to reach further \
             than a classic-BPF offset can express",
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Follow the program from the top, taking every branch as `matched` says,
    /// and return the action word it ends at.
    fn run(prog: &[libc::sock_filter], mut matched: impl FnMut(usize) -> bool) -> u32 {
        let mut at = 0;
        for _ in 0..prog.len() {
            let insn = prog[at];
            if insn.code == (BPF_RET | BPF_K) {
                return insn.k;
            }
            let step = if insn.code == (BPF_JMP | BPF_JEQ | BPF_K)
                || insn.code == (BPF_JMP | BPF_JGE | BPF_K)
            {
                if matched(at) { insn.jt } else { insn.jf }
            } else {
                0
            };
            at += 1 + usize::from(step);
        }
        panic!("program ran off the end without returning");
    }

    /// Where the prologue's comparisons sit: the architecture test, and on
    /// x86-64 the x32 rejection after it.
    const ARCH_TEST: usize = 1;
    const X32_TEST: Option<usize> = if cfg!(target_arch = "x86_64") {
        Some(3)
    } else {
        None
    };

    /// A `matched` predicate describing an ordinary native call -- the
    /// architecture matches and the x32 marker is absent -- leaving `rule` to
    /// decide the rest.
    ///
    /// Spelled out rather than left to `|_| true`, which since the x32 test
    /// exists would mean "and it is an x32 call", and would answer a question
    /// the test was not asking.
    fn native(rule: impl Fn(usize) -> bool) -> impl Fn(usize) -> bool {
        move |at| {
            if at == ARCH_TEST {
                true
            } else if X32_TEST == Some(at) {
                false
            } else {
                rule(at)
            }
        }
    }

    /// A filter that matched on the syscall number alone would deny the numbers
    /// it was written for and permit whatever they mean in the other ABI, so
    /// the architecture has to be settled before the number is even loaded.
    //
    // [spec:sandbox:req:seccomp.filter-arch-check/test]
    #[test]
    fn the_architecture_is_checked_before_the_syscall_number_is_loaded() {
        let mut filter = Filter::new(Action::Allow);
        filter.on_syscall(42, Action::Errno(1));
        let prog = filter.build().unwrap();

        assert_eq!(prog[0].code, BPF_LD | BPF_W | BPF_ABS);
        assert_eq!(prog[0].k, ARCH_OFFSET, "the first load must be the arch");
        assert_eq!(prog[1].code, BPF_JMP | BPF_JEQ | BPF_K);
        assert_eq!(prog[1].k, NATIVE_AUDIT_ARCH);

        let loads_nr = |insn: &libc::sock_filter| {
            insn.code == (BPF_LD | BPF_W | BPF_ABS) && insn.k == NR_OFFSET
        };
        let first_nr_load = prog.iter().position(loads_nr).expect("nr is loaded");
        assert!(
            first_nr_load > 1,
            "nr was loaded at {first_nr_load}, before the arch comparison",
        );
    }

    /// x32 carries the same audit architecture as x86-64 and differs only by a
    /// bit in the syscall number, so the architecture test lets it through. A
    /// caller that sets the bit would then miss every rule and land on the
    /// default -- which for a deny-list is "allow".
    //
    // [spec:sandbox:req:seccomp.x32/test]
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn an_x32_syscall_number_is_denied_before_any_rule() {
        // One syscall this filter has a rule for, and one it does not. Named
        // rather than written inline: a bare number beside a bitwise or reads
        // as a bit pattern, and these are ordinary x86-64 syscall numbers.
        const PTRACE: u32 = 101;
        const GETPID: u32 = 39;

        let mut filter = Filter::new(Action::Allow);
        filter.on_syscall(PTRACE, Action::Errno(u16::try_from(libc::EPERM).unwrap()));
        let prog = filter.build().unwrap();

        let decide = |nr: u32| {
            let mut data = [0u8; 64];
            data[0..4].copy_from_slice(&nr.to_ne_bytes());
            data[4..8].copy_from_slice(&native_audit_arch().to_ne_bytes());
            evaluate(&prog, &data)
        };

        // The rule works for the number it names.
        assert_eq!(
            decide(PTRACE),
            Action::Errno(u16::try_from(libc::EPERM).unwrap()).ret_word(),
        );

        // The same syscall through x32 is denied outright rather than allowed,
        // and so is one this filter has no rule for: the marker alone settles
        // it, since a rule written in native numbers cannot speak to a marked
        // one at all.
        assert_eq!(decide(X32_SYSCALL_BIT | PTRACE), FOREIGN_ARCH.ret_word());
        assert_eq!(decide(X32_SYSCALL_BIT | GETPID), FOREIGN_ARCH.ret_word());
        assert_eq!(decide(X32_SYSCALL_BIT), FOREIGN_ARCH.ret_word());

        // And an ordinary number the filter has no rule for still reaches the
        // default, so the check has not swallowed everything.
        assert_eq!(decide(GETPID), Action::Allow.ret_word());
    }

    /// A call from another personality is denied outright, without the rules
    /// being consulted -- even when the default action is to allow.
    //
    // [spec:sandbox:req:seccomp.filter-arch-check/test]
    #[test]
    fn a_foreign_architecture_is_denied_even_when_the_default_allows() {
        let mut filter = Filter::new(Action::Allow);
        filter.on_syscall(42, Action::Errno(u16::try_from(libc::EPERM).unwrap()));
        let prog = filter.build().unwrap();

        // Fail the arch comparison at [1]; match nothing else.
        let reached = run(&prog, |at| at != 1);
        assert_eq!(reached, FOREIGN_ARCH.ret());
        assert_ne!(reached, Action::Allow.ret());
    }

    /// The arch comparison at [1] passing must lead into the rules, not around
    /// them.
    //
    // [spec:sandbox:req:seccomp.filter-arch-check/test]
    #[test]
    fn the_native_architecture_falls_through_to_the_rules() {
        let mut filter = Filter::new(Action::Allow);
        filter.on_syscall(7, Action::Errno(13));
        let prog = filter.build().unwrap();

        // Arch matches (so [1] falls through), and the rule test matches.
        assert_eq!(run(&prog, native(|_| true)), Action::Errno(13).ret());
    }

    /// Every rule's branch has to land on that rule's own action, which is the
    /// part hand-computed offsets get wrong.
    //
    // [spec:sandbox:req:seccomp.no-libseccomp/test]
    #[test]
    fn each_rule_reaches_its_own_action() {
        let rules = [
            (10, Action::Errno(1)),
            (20, Action::KillProcess),
            (30, Action::Errno(2)),
            (40, Action::Errno(1)),
        ];
        let mut filter = Filter::new(Action::Allow);
        for (nr, action) in rules {
            filter.on_syscall(nr, action);
        }
        let prog = filter.build().unwrap();

        for (index, (_, expected)) in rules.iter().enumerate() {
            // Plain syscall rules assemble into two instructions each, after
            // the prologue, so this rule's comparison is the second
            // instruction of its own block.
            let compare_at = PROLOGUE + 2 * index + 1;
            // Arch matches (the comparison at [1]); of the rules, only this one.
            let reached = run(&prog, native(|at| at == compare_at));
            assert_eq!(
                reached,
                expected.ret(),
                "rule {index} did not reach its own action",
            );
        }
    }

    /// Matching no rule falls through to the default.
    //
    // [spec:sandbox:req:seccomp.no-libseccomp/test]
    #[test]
    fn matching_nothing_reaches_the_default() {
        let mut filter = Filter::new(Action::Errno(99));
        filter.on_syscall(1, Action::Allow);
        filter.on_syscall(2, Action::KillProcess);
        let prog = filter.build().unwrap();

        // Arch matches at [1]; no rule test matches.
        assert_eq!(run(&prog, native(|_| false)), Action::Errno(99).ret());
    }

    /// An argument rule fires only for its own syscall. A different syscall
    /// must skip the argument comparison rather than fall into it, or the rule
    /// would test whatever that syscall put in the same position.
    //
    // [spec:sandbox:req:seccomp.no-libseccomp/test]
    #[test]
    fn an_argument_rule_does_not_fire_for_another_syscall() {
        let mut filter = Filter::new(Action::Allow);
        filter.on_syscall_argument(16, 1, 0x5412, Action::Errno(1));
        let prog = filter.build().unwrap();

        // Arch matches at [1]; the rule's nr comparison does not; its argument
        // comparison would match if it were ever reached.
        let nr_at = PROLOGUE + 1;
        let arg_at = PROLOGUE + 3;
        assert_eq!(run(&prog, native(|at| at == arg_at)), Action::Allow.ret());
        assert_ne!(nr_at, arg_at);
        // Both match: the rule fires.
        assert_eq!(run(&prog, native(|_| true)), Action::Errno(1).ret());
    }

    /// Argument rules sit between plain ones without disturbing either, which
    /// is the case block offsets get wrong: the two rule kinds are different
    /// lengths.
    //
    // [spec:sandbox:req:seccomp.no-libseccomp/test]
    #[test]
    fn rules_of_both_kinds_keep_their_own_offsets() {
        let mut filter = Filter::new(Action::Allow);
        filter.on_syscall(10, Action::Errno(1));
        filter.on_syscall_argument(16, 1, 0x5412, Action::Errno(2));
        filter.on_syscall(20, Action::Errno(3));
        let prog = filter.build().unwrap();

        // After the prologue: [+0..+2) plain, [+2..+6) argument, [+6..+8) plain.
        let p = PROLOGUE;
        assert_eq!(run(&prog, native(|at| at == p + 1)), Action::Errno(1).ret());
        assert_eq!(
            run(&prog, native(|at| at == p + 3 || at == p + 5)),
            Action::Errno(2).ret(),
        );
        assert_eq!(run(&prog, native(|at| at == p + 7)), Action::Errno(3).ret());
        assert_eq!(run(&prog, native(|_| false)), Action::Allow.ret());
    }

    /// A masked rule narrows the accumulator to the field it is about, so one
    /// rule covers every value whose masked bits match. Without it the same
    /// policy would need a rule per encodable value.
    //
    // [spec:sandbox:req:seccomp.argument-mask/test]
    #[test]
    fn a_masked_argument_matches_a_field_rather_than_a_value() {
        const S_IFMT: u32 = 0xf000;
        const S_IFCHR: u32 = 0x2000;

        let mut filter = Filter::new(Action::Allow);
        filter.on_syscall_argument_masked(133, 1, S_IFMT, S_IFCHR, Action::Errno(0));
        let prog = filter.build().unwrap();

        let decide = |mode: u64| {
            let mut data = [0u8; 64];
            data[0..4].copy_from_slice(&133u32.to_ne_bytes());
            data[4..8].copy_from_slice(&native_audit_arch().to_ne_bytes());
            data[24..32].copy_from_slice(&mode.to_ne_bytes());
            evaluate(&prog, &data)
        };

        // Any character device, whatever permission bits ride along.
        assert_eq!(decide(0x2000), Action::Errno(0).ret_word());
        assert_eq!(decide(0x2000 | 0o644), Action::Errno(0).ret_word());
        assert_eq!(decide(0x21ff), Action::Errno(0).ret_word());
        // A FIFO and a regular file are a different file type and pass through.
        assert_eq!(decide(0x1000 | 0o644), Action::Allow.ret_word());
        assert_eq!(decide(0o644), Action::Allow.ret_word());
    }

    /// The mask instruction sits between the load and the comparison, and the
    /// branch offset has to count it. An unmasked rule beside a masked one
    /// keeps its own shorter shape.
    //
    // [spec:sandbox:req:seccomp.argument-mask/test]
    #[test]
    fn masked_and_unmasked_rules_keep_their_own_offsets() {
        let mut filter = Filter::new(Action::Allow);
        filter.on_syscall_argument(10, 1, 0x5412, Action::Errno(1));
        filter.on_syscall_argument_masked(20, 2, 0xf000, 0x2000, Action::Errno(2));
        filter.on_syscall(30, Action::Errno(3));
        let prog = filter.build().unwrap();

        let decide = |nr: u32, arg1: u64, arg2: u64| {
            let mut data = [0u8; 64];
            data[0..4].copy_from_slice(&nr.to_ne_bytes());
            data[4..8].copy_from_slice(&native_audit_arch().to_ne_bytes());
            data[24..32].copy_from_slice(&arg1.to_ne_bytes());
            data[32..40].copy_from_slice(&arg2.to_ne_bytes());
            evaluate(&prog, &data)
        };

        assert_eq!(decide(10, 0x5412, 0), Action::Errno(1).ret_word());
        assert_eq!(decide(20, 0, 0x2180), Action::Errno(2).ret_word());
        assert_eq!(decide(30, 0, 0), Action::Errno(3).ret_word());
        assert_eq!(decide(20, 0, 0x1180), Action::Allow.ret_word());
        assert_eq!(decide(99, 0, 0), Action::Allow.ret_word());
    }

    /// An errno rides in the low 16 bits of the return word, and must not
    /// disturb the action bits above it.
    //
    // [spec:sandbox:req:seccomp.no-libseccomp/test]
    #[test]
    fn an_errno_stays_inside_the_data_field() {
        let word = Action::Errno(u16::try_from(libc::ECONNREFUSED).unwrap()).ret();
        assert_eq!(
            word & libc::SECCOMP_RET_DATA,
            u32::try_from(libc::ECONNREFUSED).unwrap()
        );
        assert_eq!(word & !libc::SECCOMP_RET_DATA, libc::SECCOMP_RET_ERRNO);
    }

    /// A branch offset is one byte. Refusing to assemble beats emitting a
    /// program whose offsets wrapped, which the kernel would load without
    /// complaint.
    //
    // [spec:sandbox:req:seccomp.no-libseccomp/test]
    #[test]
    fn a_filter_too_long_to_encode_is_refused() {
        let mut filter = Filter::new(Action::Allow);
        for nr in 0..400 {
            filter.on_syscall(nr, Action::Errno(1));
        }
        let e = filter.build().unwrap_err();
        assert!(e.to_string().contains("too long"), "{e}");
    }

    /// The composed `AUDIT_ARCH` value has to be the kernel's, or the filter
    /// denies everything on a machine it was built for.
    //
    // [spec:sandbox:req:seccomp.filter-arch-check/test]
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn the_composed_audit_arch_is_the_documented_one() {
        // AUDIT_ARCH_X86_64 from <linux/audit.h>.
        assert_eq!(NATIVE_AUDIT_ARCH, 0xc000_003e);
    }
}
