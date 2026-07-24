// Port of network.c: rtnetlink loopback bring-up. Netlink messages are built
// and parsed as plain byte slices at explicit, kernel-ABI wire offsets rather
// than by casting the buffer to `struct nlmsghdr *`; the kernel NLMSG_*/RTA_*
// accessor macros are hand-rolled below since `libc` does not expose them.
// Socket syscalls go through `rustix::net` (which speaks `AF_NETLINK`
// natively); only `if_nametoindex` remains on `libc`, as rustix has no
// equivalent.

use crate::utils;

use std::ffi::{c_int, c_uint};
use std::mem::{offset_of, size_of};
use std::sync::atomic::{AtomicU32, Ordering};

use rustix::fd::{AsFd, BorrowedFd};
use rustix::io::retry_on_intr;
use rustix::net::{
    bind, netlink::SocketAddrNetlink, recv, sendto, socket_with, AddressFamily, RecvFlags,
    SendFlags, SocketFlags, SocketType,
};

// Set the C-style errno that the surrounding code (and die_with_error()) reads.
fn set_errno(e: c_int) {
    // SAFETY: `__errno_location` returns a valid pointer to this thread's
    // errno slot for as long as the thread lives.
    unsafe { *libc::__errno_location() = e }
}

// Bridge a rustix error back into errno. The linux_raw backend does not touch
// the libc errno, so we set it explicitly to preserve the -1/errno contract.
fn set_errno_from(e: rustix::io::Errno) {
    set_errno(e.raw_os_error());
}

// getpid(), matching the C calls in this file. `rustix` issues the raw syscall
// (no caching), so the value is identical to `libc::getpid()`.
fn getpid() -> libc::pid_t {
    rustix::process::getpid().as_raw_nonzero().get()
}

// Kernel netlink/rtnetlink alignment macros. `libc` does not expose these, so
// they are hand-rolled here to match <linux/netlink.h> and <linux/rtnetlink.h>:
//   NLMSG_ALIGNTO / NLMSG_ALIGN, NLMSG_HDRLEN, NLMSG_LENGTH, NLMSG_DATA,
//   NLMSG_NEXT, RTA_ALIGNTO / RTA_ALIGN, RTA_LENGTH, RTA_DATA.
const NLMSG_ALIGNTO: usize = 4;
const RTA_ALIGNTO: usize = 4;

const fn nlmsg_align(len: usize) -> usize {
    (len + NLMSG_ALIGNTO - 1) & !(NLMSG_ALIGNTO - 1)
}

const fn rta_align(len: usize) -> usize {
    (len + RTA_ALIGNTO - 1) & !(RTA_ALIGNTO - 1)
}

const NLMSG_HDRLEN: usize = nlmsg_align(NLMSGHDR_SIZE);

const fn nlmsg_length(size: usize) -> usize {
    nlmsg_align(NLMSG_HDRLEN) + size
}

const fn rta_length(len: usize) -> usize {
    rta_align(RTATTR_SIZE) + len
}

// NLMSG_DATA(nlh): the payload offset just past the aligned netlink header.
// Messages always start at offset 0 of their buffer here, so this is a plain
// constant rather than a pointer computation.
const NLMSG_DATA_OFF: usize = NLMSG_HDRLEN;

// RTA_DATA(rta): the payload offset just past the aligned rtattr header,
// relative to the start of the attribute.
const RTA_DATA_OFF: usize = rta_align(RTATTR_SIZE);

// ---------------------------------------------------------------------------
// Wire layout of the kernel structures this file reads and writes. Netlink
// fields are in native byte order. Every offset and size is checked against
// the corresponding `libc` struct at compile time below, so these cannot drift
// from the C definitions the port was derived from.
// ---------------------------------------------------------------------------

// struct nlmsghdr { __u32 nlmsg_len; __u16 nlmsg_type; __u16 nlmsg_flags;
//                   __u32 nlmsg_seq; __u32 nlmsg_pid; }
const NLMSGHDR_SIZE: usize = 16;
const NLMSGHDR_LEN_OFF: usize = 0;
const NLMSGHDR_TYPE_OFF: usize = 4;
const NLMSGHDR_FLAGS_OFF: usize = 6;
const NLMSGHDR_SEQ_OFF: usize = 8;
const NLMSGHDR_PID_OFF: usize = 12;

// struct rtattr { unsigned short rta_len; unsigned short rta_type; }
const RTATTR_SIZE: usize = 4;
const RTATTR_LEN_OFF: usize = 0;
const RTATTR_TYPE_OFF: usize = 2;

// struct ifaddrmsg { __u8 ifa_family; __u8 ifa_prefixlen; __u8 ifa_flags;
//                    __u8 ifa_scope; __u32 ifa_index; }
const IFADDRMSG_SIZE: usize = 8;
const IFADDRMSG_FAMILY_OFF: usize = 0;
const IFADDRMSG_PREFIXLEN_OFF: usize = 1;
const IFADDRMSG_FLAGS_OFF: usize = 2;
const IFADDRMSG_SCOPE_OFF: usize = 3;
const IFADDRMSG_INDEX_OFF: usize = 4;

// struct ifinfomsg { unsigned char ifi_family; unsigned char __ifi_pad;
//                    unsigned short ifi_type; int ifi_index;
//                    unsigned int ifi_flags; unsigned int ifi_change; }
const IFINFOMSG_SIZE: usize = 16;
const IFINFOMSG_FAMILY_OFF: usize = 0;
const IFINFOMSG_TYPE_OFF: usize = 2;
const IFINFOMSG_INDEX_OFF: usize = 4;
const IFINFOMSG_FLAGS_OFF: usize = 8;
const IFINFOMSG_CHANGE_OFF: usize = 12;

// struct in_addr { __be32 s_addr; }
const IN_ADDR_SIZE: usize = 4;

const _: () = {
    assert!(NLMSGHDR_SIZE == size_of::<libc::nlmsghdr>());
    assert!(NLMSGHDR_LEN_OFF == offset_of!(libc::nlmsghdr, nlmsg_len));
    assert!(NLMSGHDR_TYPE_OFF == offset_of!(libc::nlmsghdr, nlmsg_type));
    assert!(NLMSGHDR_FLAGS_OFF == offset_of!(libc::nlmsghdr, nlmsg_flags));
    assert!(NLMSGHDR_SEQ_OFF == offset_of!(libc::nlmsghdr, nlmsg_seq));
    assert!(NLMSGHDR_PID_OFF == offset_of!(libc::nlmsghdr, nlmsg_pid));

    assert!(RTATTR_SIZE == size_of::<libc::rtattr>());
    assert!(RTATTR_LEN_OFF == offset_of!(libc::rtattr, rta_len));
    assert!(RTATTR_TYPE_OFF == offset_of!(libc::rtattr, rta_type));

    assert!(IFADDRMSG_SIZE == size_of::<libc::ifaddrmsg>());
    assert!(IFADDRMSG_FAMILY_OFF == offset_of!(libc::ifaddrmsg, ifa_family));
    assert!(IFADDRMSG_PREFIXLEN_OFF == offset_of!(libc::ifaddrmsg, ifa_prefixlen));
    assert!(IFADDRMSG_FLAGS_OFF == offset_of!(libc::ifaddrmsg, ifa_flags));
    assert!(IFADDRMSG_SCOPE_OFF == offset_of!(libc::ifaddrmsg, ifa_scope));
    assert!(IFADDRMSG_INDEX_OFF == offset_of!(libc::ifaddrmsg, ifa_index));

    assert!(IFINFOMSG_SIZE == size_of::<libc::ifinfomsg>());
    assert!(IFINFOMSG_FAMILY_OFF == offset_of!(libc::ifinfomsg, ifi_family));
    assert!(IFINFOMSG_TYPE_OFF == offset_of!(libc::ifinfomsg, ifi_type));
    assert!(IFINFOMSG_INDEX_OFF == offset_of!(libc::ifinfomsg, ifi_index));
    assert!(IFINFOMSG_FLAGS_OFF == offset_of!(libc::ifinfomsg, ifi_flags));
    assert!(IFINFOMSG_CHANGE_OFF == offset_of!(libc::ifinfomsg, ifi_change));

    assert!(IN_ADDR_SIZE == size_of::<libc::in_addr>());
};

// Native-endian field accessors over a message buffer. Indexing is bounds
// checked, so a malformed offset panics rather than reading out of bounds.
fn read_u16(buf: &[u8], off: usize) -> u16 {
    u16::from_ne_bytes([buf[off], buf[off + 1]])
}

fn read_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_ne_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn write_u16(buf: &mut [u8], off: usize, value: u16) {
    buf[off..off + 2].copy_from_slice(&value.to_ne_bytes());
}

fn write_u32(buf: &mut [u8], off: usize, value: u32) {
    buf[off..off + 4].copy_from_slice(&value.to_ne_bytes());
}

// header->nlmsg_len, for a message starting at offset 0 of `msg`.
fn nlmsg_len(msg: &[u8]) -> usize {
    read_u32(msg, NLMSGHDR_LEN_OFF) as usize
}

fn set_nlmsg_len(msg: &mut [u8], len: usize) {
    write_u32(msg, NLMSGHDR_LEN_OFF, len as u32);
}

// [spec:bubblewrap:def:network.add-rta-fn]
// [spec:bubblewrap:sem:network.add-rta-fn]
//
// Appends an rtattr to the message at the start of `buffer` and returns the
// offset of the attribute payload within `buffer`.
//
// Note the C quirk this preserves: the attribute is placed at the *aligned*
// end of the message, but `nlmsg_len` is then left holding the *unaligned*
// total (aligned start + RTA_LENGTH(size)). The next call re-aligns it, and
// the kernel tolerates the trailing message length.
fn add_rta(buffer: &mut [u8], type_: c_int, size: usize) -> usize {
    let rta_size = rta_length(size);

    let rta = nlmsg_align(nlmsg_len(buffer));
    write_u16(buffer, rta + RTATTR_TYPE_OFF, type_ as u16);
    write_u16(buffer, rta + RTATTR_LEN_OFF, rta_size as u16);

    set_nlmsg_len(buffer, rta + rta_size);

    rta + RTA_DATA_OFF
}

// [spec:bubblewrap:def:network.rtnl-send-request-fn]
// [spec:bubblewrap:sem:network.rtnl-send-request-fn]
fn rtnl_send_request(rtnl_fd: BorrowedFd<'_>, buffer: &[u8]) -> c_int {
    // struct sockaddr_nl dst_addr = { AF_NETLINK, 0 }: the kernel, nl_pid 0.
    let dst_addr = SocketAddrNetlink::new(0, 0);
    let len = nlmsg_len(buffer);

    let sent = retry_on_intr(|| sendto(rtnl_fd, &buffer[..len], SendFlags::empty(), &dst_addr));
    match sent {
        Ok(_) => 0,
        Err(e) => {
            set_errno_from(e);
            -1
        }
    }
}

// [spec:bubblewrap:def:network.rtnl-read-reply-fn]
// [spec:bubblewrap:sem:network.rtnl-read-reply-fn]
fn rtnl_read_reply(rtnl_fd: BorrowedFd<'_>, seq_nr: c_uint) -> c_int {
    let mut buffer = [0u8; 1024];

    loop {
        let received = match retry_on_intr(|| recv(rtnl_fd, &mut buffer[..], RecvFlags::empty())) {
            Ok((received, _)) => received,
            Err(e) => {
                set_errno_from(e);
                return -1;
            }
        };

        // NLMSG_NEXT walks the buffer by advancing an offset while decrementing
        // the remaining byte count; `remaining` is signed because the C
        // `received` is an ssize_t that may go negative on a truncated tail.
        let mut offset = 0usize;
        let mut remaining = received as isize;
        while remaining >= NLMSG_HDRLEN as isize {
            // offset == received - remaining, so `remaining >= NLMSG_HDRLEN`
            // guarantees a whole header is in bounds here.
            let rheader = &buffer[offset..];

            if read_u32(rheader, NLMSGHDR_SEQ_OFF) != seq_nr {
                return -1;
            }
            if read_u32(rheader, NLMSGHDR_PID_OFF) as libc::pid_t != getpid() {
                return -1;
            }
            let nlmsg_type = read_u16(rheader, NLMSGHDR_TYPE_OFF);
            if nlmsg_type == libc::NLMSG_ERROR as u16 {
                // The payload is a `struct nlmsgerr`, whose leading `error` is
                // zero for an ACK and a negative errno otherwise. A truncated
                // message carries no such word; the C read one anyway.
                if remaining < (NLMSG_DATA_OFF + 4) as isize {
                    set_errno(libc::EBADMSG);
                    return -1;
                }
                let err = read_u32(rheader, NLMSG_DATA_OFF) as i32;
                if err == 0 {
                    return 0;
                }

                // Surface why the request failed. The C discarded this, so
                // callers could only report that something went wrong.
                set_errno(err.saturating_neg());
                return -1;
            }
            if nlmsg_type == libc::NLMSG_DONE as u16 {
                return 0;
            }

            // NLMSG_NEXT(rheader, received). A header claiming a length
            // shorter than itself would advance by zero and spin forever.
            let claimed = nlmsg_len(rheader);
            if claimed < NLMSG_HDRLEN {
                set_errno(libc::EBADMSG);
                return -1;
            }
            let aligned = nlmsg_align(claimed);
            offset += aligned;
            remaining -= aligned as isize;
        }
    }
}

// [spec:bubblewrap:def:network.rtnl-do-request-fn]
// [spec:bubblewrap:sem:network.rtnl-do-request-fn]
fn rtnl_do_request(rtnl_fd: BorrowedFd<'_>, buffer: &[u8]) -> c_int {
    if rtnl_send_request(rtnl_fd, buffer) != 0 {
        return -1;
    }

    if rtnl_read_reply(rtnl_fd, read_u32(buffer, NLMSGHDR_SEQ_OFF)) != 0 {
        return -1;
    }

    0
}

// [spec:bubblewrap:def:network.rtnl-setup-request-fn]
// [spec:bubblewrap:sem:network.rtnl-setup-request-fn]
//
// Zeroes and initialises a netlink header at the start of `buffer`; the
// payload begins at NLMSG_DATA_OFF.
fn rtnl_setup_request(buffer: &mut [u8], type_: c_int, flags: c_int, size: usize) {
    let len = nlmsg_length(size);
    static COUNTER: AtomicU32 = AtomicU32::new(0);

    buffer[..len].fill(0);

    write_u32(buffer, NLMSGHDR_LEN_OFF, len as u32);
    write_u16(buffer, NLMSGHDR_TYPE_OFF, type_ as u16);
    write_u16(
        buffer,
        NLMSGHDR_FLAGS_OFF,
        (flags | libc::NLM_F_REQUEST) as u16,
    );
    // static uint32_t counter = 0; header->nlmsg_seq = counter++;
    write_u32(
        buffer,
        NLMSGHDR_SEQ_OFF,
        COUNTER.fetch_add(1, Ordering::Relaxed),
    );
    write_u32(buffer, NLMSGHDR_PID_OFF, getpid() as u32);
}

// [spec:bubblewrap:def:network.loopback-setup-fn]
// [spec:bubblewrap:sem:network.loopback-setup-fn]
pub fn loopback_setup() {
    let mut buffer = [0u8; 1024];
    // struct sockaddr_nl src_addr = { AF_NETLINK, 0 }; src_addr.nl_pid = getpid ();
    let src_addr = SocketAddrNetlink::new(getpid() as u32, 0);

    // SAFETY: `if_nametoindex` reads the NUL-terminated string it is given and
    // returns an integer; the literal is a valid C string. `rustix` has no
    // equivalent, so this stays on libc.
    let if_loopback = unsafe { libc::if_nametoindex(c"lo".as_ptr()) } as c_int;
    if if_loopback <= 0 {
        utils::die_with_error("loopback: Failed to look up lo");
    }

    // socket (PF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE). rustix
    // spells NETLINK_ROUTE (== 0) as the `None` protocol. The returned
    // `OwnedFd` stands in for the C `cleanup_fd` attribute: it closes the
    // socket on scope exit.
    let rtnl_fd = match socket_with(
        AddressFamily::NETLINK,
        SocketType::RAW,
        SocketFlags::CLOEXEC,
        None,
    ) {
        Ok(fd) => fd,
        Err(e) => {
            set_errno_from(e);
            utils::die_with_error("loopback: Failed to create NETLINK_ROUTE socket");
        }
    };

    if let Err(e) = bind(&rtnl_fd, &src_addr) {
        set_errno_from(e);
        utils::die_with_error("loopback: Failed to bind NETLINK_ROUTE socket");
    }

    rtnl_setup_request(
        &mut buffer,
        libc::RTM_NEWADDR as c_int,
        libc::NLM_F_CREATE | libc::NLM_F_EXCL | libc::NLM_F_ACK,
        IFADDRMSG_SIZE,
    );

    // addmsg = NLMSG_DATA (header)
    let addmsg = NLMSG_DATA_OFF;
    buffer[addmsg + IFADDRMSG_FAMILY_OFF] = libc::AF_INET as u8;
    buffer[addmsg + IFADDRMSG_PREFIXLEN_OFF] = 8;
    buffer[addmsg + IFADDRMSG_FLAGS_OFF] = libc::IFA_F_PERMANENT as u8;
    buffer[addmsg + IFADDRMSG_SCOPE_OFF] = libc::RT_SCOPE_HOST;
    write_u32(
        &mut buffer,
        addmsg + IFADDRMSG_INDEX_OFF,
        if_loopback as u32,
    );

    // ip_addr->s_addr = htonl (INADDR_LOOPBACK): the big-endian 127.0.0.1
    // stored as native bytes, i.e. 7f 00 00 01 on the wire.
    let ip_addr = add_rta(&mut buffer, libc::IFA_LOCAL as c_int, IN_ADDR_SIZE);
    write_u32(&mut buffer, ip_addr, libc::INADDR_LOOPBACK.to_be());

    let ip_addr = add_rta(&mut buffer, libc::IFA_ADDRESS as c_int, IN_ADDR_SIZE);
    write_u32(&mut buffer, ip_addr, libc::INADDR_LOOPBACK.to_be());

    assert!(nlmsg_len(&buffer) < buffer.len());

    if rtnl_do_request(rtnl_fd.as_fd(), &buffer) != 0 {
        utils::die_with_error("loopback: Failed RTM_NEWADDR");
    }

    rtnl_setup_request(
        &mut buffer,
        libc::RTM_NEWLINK as c_int,
        libc::NLM_F_ACK,
        IFINFOMSG_SIZE,
    );

    // infomsg = NLMSG_DATA (header)
    let infomsg = NLMSG_DATA_OFF;
    buffer[infomsg + IFINFOMSG_FAMILY_OFF] = libc::AF_UNSPEC as u8;
    write_u16(&mut buffer, infomsg + IFINFOMSG_TYPE_OFF, 0);
    write_u32(
        &mut buffer,
        infomsg + IFINFOMSG_INDEX_OFF,
        if_loopback as u32,
    );
    write_u32(
        &mut buffer,
        infomsg + IFINFOMSG_FLAGS_OFF,
        libc::IFF_UP as u32,
    );
    write_u32(
        &mut buffer,
        infomsg + IFINFOMSG_CHANGE_OFF,
        libc::IFF_UP as u32,
    );

    assert!(nlmsg_len(&buffer) < buffer.len());

    if rtnl_do_request(rtnl_fd.as_fd(), &buffer) != 0 {
        utils::die_with_error("loopback: Failed RTM_NEWLINK");
    }

    // cleanup_fd handler: close the netlink socket on scope exit.
    drop(rtnl_fd);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    // `rtnl_setup_request` bumps a process-wide sequence counter, so the tests
    // that observe it must not interleave.
    static SEQ_LOCK: Mutex<()> = Mutex::new(());

    fn lock_seq() -> std::sync::MutexGuard<'static, ()> {
        SEQ_LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    // [spec:bubblewrap:sem:network.add-rta-fn/test]
    #[test]
    fn test_add_rta() {
        let mut buf = [0u8; 256];

        // Start with just the (aligned) netlink header present.
        set_nlmsg_len(&mut buf, NLMSG_HDRLEN);

        let size1 = IN_ADDR_SIZE;
        let data1 = add_rta(&mut buf, libc::IFA_LOCAL as c_int, size1);

        // The first attribute sits right after the aligned header.
        let rta1 = NLMSG_HDRLEN;
        assert_eq!(read_u16(&buf, rta1 + RTATTR_TYPE_OFF), libc::IFA_LOCAL);
        // rta_len records the un-padded attribute length.
        assert_eq!(
            read_u16(&buf, rta1 + RTATTR_LEN_OFF) as usize,
            rta_length(size1)
        );

        // nlmsg_len advanced by the (aligned) attribute size.
        assert_eq!(nlmsg_len(&buf), NLMSG_HDRLEN + rta_length(size1));

        // The returned offset is the attribute payload, just past the aligned
        // rtattr header.
        assert_eq!(data1, rta1 + rta_align(RTATTR_SIZE));

        // A second attribute is laid out back-to-back, starting at the aligned
        // end of the first.
        let len_before = nlmsg_len(&buf);
        let size2 = IN_ADDR_SIZE;
        let data2 = add_rta(&mut buf, libc::IFA_ADDRESS as c_int, size2);

        let rta2 = nlmsg_align(len_before);
        assert_eq!(read_u16(&buf, rta2 + RTATTR_TYPE_OFF), libc::IFA_ADDRESS);
        assert_eq!(
            read_u16(&buf, rta2 + RTATTR_LEN_OFF) as usize,
            rta_length(size2)
        );
        assert_eq!(nlmsg_len(&buf), nlmsg_align(len_before) + rta_length(size2));
        assert_eq!(data2, rta2 + rta_align(RTATTR_SIZE));
    }

    // The RTM_NEWADDR request is built byte-for-byte the way network.c builds
    // it; pin the exact wire image so any drift in the offsets, alignment or
    // field values is caught here.
    #[test]
    fn test_rtm_newaddr_wire_image() {
        let _seq_guard = lock_seq();
        let mut buffer = [0u8; 1024];
        let if_loopback: c_int = 1;

        rtnl_setup_request(
            &mut buffer,
            libc::RTM_NEWADDR as c_int,
            libc::NLM_F_CREATE | libc::NLM_F_EXCL | libc::NLM_F_ACK,
            IFADDRMSG_SIZE,
        );
        let seq = read_u32(&buffer, NLMSGHDR_SEQ_OFF);

        let addmsg = NLMSG_DATA_OFF;
        buffer[addmsg + IFADDRMSG_FAMILY_OFF] = libc::AF_INET as u8;
        buffer[addmsg + IFADDRMSG_PREFIXLEN_OFF] = 8;
        buffer[addmsg + IFADDRMSG_FLAGS_OFF] = libc::IFA_F_PERMANENT as u8;
        buffer[addmsg + IFADDRMSG_SCOPE_OFF] = libc::RT_SCOPE_HOST;
        write_u32(
            &mut buffer,
            addmsg + IFADDRMSG_INDEX_OFF,
            if_loopback as u32,
        );

        let ip_addr = add_rta(&mut buffer, libc::IFA_LOCAL as c_int, IN_ADDR_SIZE);
        write_u32(&mut buffer, ip_addr, libc::INADDR_LOOPBACK.to_be());
        let ip_addr = add_rta(&mut buffer, libc::IFA_ADDRESS as c_int, IN_ADDR_SIZE);
        write_u32(&mut buffer, ip_addr, libc::INADDR_LOOPBACK.to_be());

        // 16 (nlmsghdr) + 8 (ifaddrmsg) + 8 (IFA_LOCAL) + 8 (IFA_ADDRESS)
        assert_eq!(nlmsg_len(&buffer), 40);

        let mut expected = Vec::new();
        // struct nlmsghdr
        expected.extend_from_slice(&40u32.to_ne_bytes()); // nlmsg_len
        expected.extend_from_slice(&libc::RTM_NEWADDR.to_ne_bytes()); // nlmsg_type
        expected.extend_from_slice(
            &((libc::NLM_F_REQUEST | libc::NLM_F_CREATE | libc::NLM_F_EXCL | libc::NLM_F_ACK)
                as u16)
                .to_ne_bytes(),
        ); // nlmsg_flags
        expected.extend_from_slice(&seq.to_ne_bytes()); // nlmsg_seq
        expected.extend_from_slice(&(getpid() as u32).to_ne_bytes()); // nlmsg_pid
                                                                      // struct ifaddrmsg
        expected.push(libc::AF_INET as u8); // ifa_family
        expected.push(8); // ifa_prefixlen
        expected.push(libc::IFA_F_PERMANENT as u8); // ifa_flags
        expected.push(libc::RT_SCOPE_HOST); // ifa_scope
        expected.extend_from_slice(&1u32.to_ne_bytes()); // ifa_index
                                                         // IFA_LOCAL = 127.0.0.1
        expected.extend_from_slice(&8u16.to_ne_bytes()); // rta_len
        expected.extend_from_slice(&(libc::IFA_LOCAL).to_ne_bytes()); // rta_type
        expected.extend_from_slice(&[127, 0, 0, 1]);
        // IFA_ADDRESS = 127.0.0.1
        expected.extend_from_slice(&8u16.to_ne_bytes());
        expected.extend_from_slice(&(libc::IFA_ADDRESS).to_ne_bytes());
        expected.extend_from_slice(&[127, 0, 0, 1]);

        assert_eq!(&buffer[..40], &expected[..]);
    }

    // Likewise for RTM_NEWLINK (IFF_UP on the loopback interface).
    #[test]
    fn test_rtm_newlink_wire_image() {
        let _seq_guard = lock_seq();
        let mut buffer = [0u8; 1024];
        let if_loopback: c_int = 1;

        rtnl_setup_request(
            &mut buffer,
            libc::RTM_NEWLINK as c_int,
            libc::NLM_F_ACK,
            IFINFOMSG_SIZE,
        );
        let seq = read_u32(&buffer, NLMSGHDR_SEQ_OFF);

        let infomsg = NLMSG_DATA_OFF;
        buffer[infomsg + IFINFOMSG_FAMILY_OFF] = libc::AF_UNSPEC as u8;
        write_u16(&mut buffer, infomsg + IFINFOMSG_TYPE_OFF, 0);
        write_u32(
            &mut buffer,
            infomsg + IFINFOMSG_INDEX_OFF,
            if_loopback as u32,
        );
        write_u32(
            &mut buffer,
            infomsg + IFINFOMSG_FLAGS_OFF,
            libc::IFF_UP as u32,
        );
        write_u32(
            &mut buffer,
            infomsg + IFINFOMSG_CHANGE_OFF,
            libc::IFF_UP as u32,
        );

        // 16 (nlmsghdr) + 16 (ifinfomsg)
        assert_eq!(nlmsg_len(&buffer), 32);

        let mut expected = Vec::new();
        expected.extend_from_slice(&32u32.to_ne_bytes()); // nlmsg_len
        expected.extend_from_slice(&libc::RTM_NEWLINK.to_ne_bytes()); // nlmsg_type
        expected.extend_from_slice(
            &((libc::NLM_F_REQUEST | libc::NLM_F_ACK) as u16).to_ne_bytes(), // nlmsg_flags
        );
        expected.extend_from_slice(&seq.to_ne_bytes()); // nlmsg_seq
        expected.extend_from_slice(&(getpid() as u32).to_ne_bytes()); // nlmsg_pid
        expected.push(libc::AF_UNSPEC as u8); // ifi_family
        expected.push(0); // __ifi_pad
        expected.extend_from_slice(&0u16.to_ne_bytes()); // ifi_type
        expected.extend_from_slice(&1i32.to_ne_bytes()); // ifi_index
        expected.extend_from_slice(&(libc::IFF_UP as u32).to_ne_bytes()); // ifi_flags
        expected.extend_from_slice(&(libc::IFF_UP as u32).to_ne_bytes()); // ifi_change

        assert_eq!(&buffer[..32], &expected[..]);
    }

    // The sequence counter is a plain incrementing u32 shared by every
    // request, matching the C `static uint32_t counter = 0; counter++`.
    #[test]
    fn test_seq_counter_increments() {
        let _seq_guard = lock_seq();
        let mut buffer = [0u8; 1024];

        rtnl_setup_request(&mut buffer, libc::RTM_NEWLINK as c_int, 0, IFINFOMSG_SIZE);
        let first = read_u32(&buffer, NLMSGHDR_SEQ_OFF);
        rtnl_setup_request(&mut buffer, libc::RTM_NEWLINK as c_int, 0, IFINFOMSG_SIZE);
        let second = read_u32(&buffer, NLMSGHDR_SEQ_OFF);

        assert_eq!(second, first.wrapping_add(1));
    }
}
