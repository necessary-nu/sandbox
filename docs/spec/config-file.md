# Configuration files

A sandbox worth describing carefully is one whose command line has grown past
reading. `--args FD` already exists for length, but it is the same arguments in
a file: still positional, still unreadable, still impossible to comment.

This is the third way to describe a sandbox, after the command line and the
[`Config`] API, and it is deliberately not a fourth interpretation of what the
options mean.

## What a document is

> [spec:sandbox:def:config-file.document]
> A *configuration document* is a TOML file describing a sandbox: the filesystem
> and environment operations to perform, and the settings to apply. It describes
> the sandbox and nothing else.
>
> It is read into a `Config`, which produces the argument vector the ordinary
> parser reads. A document therefore cannot express anything the command line
> cannot, and cannot mean anything different by it.

> [spec:sandbox:req:config-file.single-implementation]
> A document MUST be turned into a `Config` and from there into arguments. The
> argument parser MUST remain the only implementation of what an option means.
>
> The alternative — a document driving the sandbox directly — would put two
> readings of every option in the tree, and they would diverge. Not at once, and
> not obviously: the second reader would be correct on the day it was written and
> wrong after the first change to the first. Anything expressible one way stays
> expressible the other because there is only one way.

## Order

> [spec:sandbox:req:config-file.order-preserved]
> Operations MUST be written as a single array of tables, each tagged with its
> kind, and MUST be applied in the order the document gives them.
>
> Order is semantic. Binding over a path and then mounting a tmpfs on it is not
> the same sandbox as the reverse, and `clearenv` after a `setenv` discards it
> where before one does not.
>
> One tagged array is the only TOML shape that carries this. A table per kind —
> `[[bind]]`, `[[tmpfs]]` — preserves order within a kind and silently loses it
> between kinds, which is exactly where it matters. That the wrong shape reads
> more naturally is what makes this worth stating.

## What a document may not contain

> [spec:sandbox:req:config-file.no-descriptors-or-command]
> A document MUST NOT name a file descriptor, and MUST NOT name the command to
> run. Options taking either stay on the command line, and a document naming one
> MUST be refused.
>
> A descriptor number is a property of the invoking process. Written in a file it
> means whatever that number happens to refer to when the file is used, which is
> a different thing on every invocation and nothing at all in a file sent to
> someone else.
>
> The command is excluded for a different reason: a document that chose what ran
> would make handing someone a configuration file equivalent to handing them a
> program. Keeping the command on the command line means a file can be read,
> reviewed and reused without deciding anything about what it will run.

## What a document must be able to contain

> [spec:sandbox:req:config-file.every-other-option]
> A document MUST be able to express every option that is not excluded above.
> An option the document has no key for is a defect in the document, not a
> choice about it.
>
> A file that holds most of an invocation is worth less than no file at all. The
> caller still writes a command line — the one option missing keeps them there —
> and now the sandbox is described in two places, with the half in the file
> looking complete. The options most likely to be left out are the long ones
> added last, which is exactly the set the file existed for.

## Shape

> [spec:sandbox:syn:config-file.schema]
> Settings live in a `[sandbox]` table and operations in `[[op]]` tables, each
> carrying a `kind`. Keys are the option names with `-` for word separators.
>
> ```toml
> [sandbox]
> unshare = ["user", "pid", "net"]
> hostname = "example"
>
> [[op]]
> kind = "bind"
> src = "/usr"
> dst = "/usr"
> opts = ["ro"]
>
> [[op]]
> kind = "tmpfs"
> dst = "/tmp"
> ```
>
> Settings are in a table rather than at the top level because TOML requires
> bare top-level keys to precede every table, so a document with settings at the
> top level would break when someone moved an operation above them.
>
> An unknown key MUST be refused rather than ignored. A misspelled key in a file
> describing a sandbox is a restriction that silently is not there.

## The hardening controls

> [spec:sandbox:syn:config-file.hardening-shape]
> The repeatable hardening options are written as tables and lists, not as the
> specification strings their command-line forms take.
>
> ```toml
> [sandbox]
> seccomp-profiles = ["default", "root-emulation"]
> apparmor-profile = "sandbox"
>
> [sandbox.limits]
> nproc = 64
> as = "1G"
> core = 0
>
> [sandbox.landlock]
> "/usr" = ["read", "exec"]
> "/tmp" = ["read", "write"]
>
> [sandbox.landlock-tcp]
> 443 = ["connect"]
> ```
>
> `--landlock /usr:read:exec` written out a dozen times is the command line this
> file exists to replace, so carrying the same colon-separated strings inside it
> would replace nothing. A path is a key rather than a field because a Landlock
> ruleset is a set: order between rules is not meaningful, and naming one path
> twice is a mistake TOML already refuses.
>
> Values still reach the same parsers, so a document cannot mean anything by a
> right, a profile name or a limit that the command line does not.

## Diagnostics

> [spec:sandbox:req:config-file.diagnostics]
> An error in a document MUST name the file, where in it the fault lies, and
> what was wrong.
>
> A configuration file is edited by hand, which is the whole reason it exists,
> so its diagnostics are read far more often than any other in this tool. "Bad
> config" sends someone back to a file with no idea where to look.

## How it is given

> [spec:sandbox:req:config-file.splice]
> `--config FILE` takes effect where it appears, exactly as though the document's
> operations and settings had been written at that point on the command line.
>
> This is what `--args FD` already does, and it means there is no precedence
> model to invent. Options are a sequence of operations rather than a set of
> settings, so "the file wins" or "the command line wins" would both be answers
> to the wrong question: a document and the options around it compose in the
> order they are written, and a caller who wants a bind applied after a
> document's writes it after the `--config`.
