// Port of network.c: rtnetlink loopback bring-up. Netlink messages are built
// and parsed as plain byte slices at explicit, kernel-ABI wire offsets rather
// than by casting the buffer to `struct nlmsghdr *`; the kernel NLMSG_*/RTA_*
// accessor macros are hand-rolled below since `libc` does not expose them.
// Socket syscalls go through `rustix::net` (which speaks `AF_NETLINK`
// natively); only `if_nametoindex` remains on `libc`, as rustix has no
// equivalent.
//
// Netlink header and attribute fields are typed as the widths they occupy on
// the wire (`u16` / `u32`); `c_int` survives only for the `if_nametoindex`
// return value, which is range-checked exactly as C did. The request helpers
// return `io::Result`, so a failure carries its own error rather than leaving
// one in a global.

use crate::utils;

use std::ffi::c_int;
use std::io;
use std::mem::{offset_of, size_of};

use rustix::fd::{AsFd, BorrowedFd};
use rustix::io::retry_on_intr;
use rustix::net::{
    bind, netlink::SocketAddrNetlink, recv, sendto, socket_with, AddressFamily, RecvFlags,
    SendFlags, SocketFlags, SocketType,
};

// getpid(), matching the C calls in this file, as the u32 the netlink pid
// field holds. `rustix` issues the raw syscall (no caching), so the value is
// identical to `libc::getpid()`; a pid is always positive, so it always fits.
fn getpid() -> u32 {
    let pid = rustix::process::getpid().as_raw_nonzero().get();
    u32::try_from(pid).expect("a pid is always positive")
}

// `libc` declares the netlink and socket constants written to the wire below as
// `c_int` / `c_uint`, but the fields they occupy are narrower. These helpers
// narrow such a constant to the field width and assert that the value actually
// fits; every caller is a `const`, so the assertion is evaluated at compile
// time and a constant that did not fit would fail the build rather than
// silently truncate.
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "range asserted immediately above the cast; callers are consts, so it is checked at compile time"
)]
const fn narrow_u16(value: c_int) -> u16 {
    assert!(value >= 0 && value <= 0xffff, "constant does not fit a u16");
    value as u16
}

#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "range asserted immediately above the cast; callers are consts, so it is checked at compile time"
)]
const fn narrow_u8(value: c_int) -> u8 {
    assert!(value >= 0 && value <= 0xff, "constant does not fit a u8");
    value as u8
}

// The kernel constants this file puts on the wire, in their wire widths.
const NLMSG_ERROR: u16 = narrow_u16(libc::NLMSG_ERROR);
const NLMSG_DONE: u16 = narrow_u16(libc::NLMSG_DONE);
const NLM_F_REQUEST: u16 = narrow_u16(libc::NLM_F_REQUEST);
const NLM_F_CREATE: u16 = narrow_u16(libc::NLM_F_CREATE);
const NLM_F_EXCL: u16 = narrow_u16(libc::NLM_F_EXCL);
const NLM_F_ACK: u16 = narrow_u16(libc::NLM_F_ACK);
const AF_INET: u8 = narrow_u8(libc::AF_INET);
const AF_UNSPEC: u8 = narrow_u8(libc::AF_UNSPEC);
// IFA_F_PERMANENT (0x80) is declared unsigned, so it only needs narrowing;
// IFF_UP (0x1) is a positive `c_int` that the wire field holds unsigned.
const IFA_F_PERMANENT: u8 = narrow_u8(libc::IFA_F_PERMANENT.cast_signed());
const IFF_UP: u32 = libc::IFF_UP.cast_unsigned();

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
    let len = u32::try_from(len).expect("a netlink message length fits in u32");
    write_u32(msg, NLMSGHDR_LEN_OFF, len);
}

//
// Appends an rtattr to the message at the start of `buffer` and returns the
// offset of the attribute payload within `buffer`.
//
// Note the C quirk this preserves: the attribute is placed at the *aligned*
// end of the message, but `nlmsg_len` is then left holding the *unaligned*
// total (aligned start + RTA_LENGTH(size)). The next call re-aligns it, and
// the kernel tolerates the trailing message length.
fn add_rta(buffer: &mut [u8], type_: u16, size: usize) -> usize {
    let rta_size = rta_length(size);

    let rta = nlmsg_align(nlmsg_len(buffer));
    write_u16(buffer, rta + RTATTR_TYPE_OFF, type_);
    // rta_len is a u16 on the wire; the attributes built here are a handful of
    // bytes, far below that, and `buffer` could not hold a larger one anyway.
    let rta_len = u16::try_from(rta_size).expect("an rtattr length fits in u16");
    write_u16(buffer, rta + RTATTR_LEN_OFF, rta_len);

    set_nlmsg_len(buffer, rta + rta_size);

    rta + RTA_DATA_OFF
}

fn rtnl_send_request(rtnl_fd: BorrowedFd<'_>, buffer: &[u8]) -> io::Result<()> {
    // struct sockaddr_nl dst_addr = { AF_NETLINK, 0 }: the kernel, nl_pid 0.
    let dst_addr = SocketAddrNetlink::new(0, 0);
    let len = nlmsg_len(buffer);

    retry_on_intr(|| sendto(rtnl_fd, &buffer[..len], SendFlags::empty(), &dst_addr))?;

    Ok(())
}

// Fails if the reply reports an error, is unparseable, or does not belong to
// this request. The C code left the errno of a mismatched sequence number or
// pid to whatever happened to be in the global; those are malformed replies,
// so they report EBADMSG here like the other unparseable ones.
fn rtnl_read_reply(rtnl_fd: BorrowedFd<'_>, seq_nr: u32) -> io::Result<()> {
    let mut buffer = [0u8; 1024];
    let bad_msg = || io::Error::from_raw_os_error(libc::EBADMSG);

    loop {
        let (received, _) = retry_on_intr(|| recv(rtnl_fd, &mut buffer[..], RecvFlags::empty()))?;

        // NLMSG_NEXT walks the buffer by advancing an offset while decrementing
        // the remaining byte count. The C `remaining` is an ssize_t that goes
        // negative on a truncated tail and so fails the loop test; saturating
        // the subtraction at zero ends the loop on exactly the same messages.
        let mut offset = 0usize;
        let mut remaining = received;
        while remaining >= NLMSG_HDRLEN {
            // offset == received - remaining, so `remaining >= NLMSG_HDRLEN`
            // guarantees a whole header is in bounds here.
            let rheader = &buffer[offset..];

            if read_u32(rheader, NLMSGHDR_SEQ_OFF) != seq_nr {
                return Err(bad_msg());
            }
            if read_u32(rheader, NLMSGHDR_PID_OFF) != getpid() {
                return Err(bad_msg());
            }
            let nlmsg_type = read_u16(rheader, NLMSGHDR_TYPE_OFF);
            if nlmsg_type == NLMSG_ERROR {
                // The payload is a `struct nlmsgerr`, whose leading `error` is
                // zero for an ACK and a negative errno otherwise. A truncated
                // message carries no such word; the C read one anyway.
                if remaining < NLMSG_DATA_OFF + 4 {
                    return Err(bad_msg());
                }
                let err = read_u32(rheader, NLMSG_DATA_OFF).cast_signed();
                if err == 0 {
                    return Ok(());
                }

                // Surface why the request failed. The C discarded this, so
                // callers could only report that something went wrong.
                return Err(io::Error::from_raw_os_error(err.saturating_neg()));
            }
            if nlmsg_type == NLMSG_DONE {
                return Ok(());
            }

            // NLMSG_NEXT(rheader, received). A header claiming a length
            // shorter than itself would advance by zero and spin forever.
            let claimed = nlmsg_len(rheader);
            if claimed < NLMSG_HDRLEN {
                return Err(bad_msg());
            }
            let aligned = nlmsg_align(claimed);
            offset += aligned;
            remaining = remaining.saturating_sub(aligned);
        }
    }
}

fn rtnl_do_request(rtnl_fd: BorrowedFd<'_>, buffer: &[u8]) -> io::Result<()> {
    rtnl_send_request(rtnl_fd, buffer)?;

    rtnl_read_reply(rtnl_fd, read_u32(buffer, NLMSGHDR_SEQ_OFF))
}

// The sequence-number space of one netlink socket.
//
// A sequence number identifies a request within a single socket's conversation
// with the kernel -- `rtnl_read_reply` accepts a reply only if it carries the
// number its own request was sent with -- so the counter belongs to the socket
// rather than to the process. The C used a file-scope `static uint32_t`, which
// worked only because there is never more than one socket open at a time.
#[derive(Default)]
struct RtnlSeq(u32);

impl RtnlSeq {
    // The number to stamp on the next request. Wraps, as the C `counter++` did.
    fn next(&mut self) -> u32 {
        let seq = self.0;
        self.0 = self.0.wrapping_add(1);
        seq
    }
}

// Zeroes and initialises a netlink header at the start of `buffer`; the
// payload begins at NLMSG_DATA_OFF.
fn rtnl_setup_request(buffer: &mut [u8], type_: u16, flags: u16, size: usize, seq: &mut RtnlSeq) {
    let len = nlmsg_length(size);

    buffer[..len].fill(0);

    set_nlmsg_len(buffer, len);
    write_u16(buffer, NLMSGHDR_TYPE_OFF, type_);
    write_u16(buffer, NLMSGHDR_FLAGS_OFF, flags | NLM_F_REQUEST);
    write_u32(buffer, NLMSGHDR_SEQ_OFF, seq.next());
    write_u32(buffer, NLMSGHDR_PID_OFF, getpid());
}

/// Brings the loopback interface up inside the sandbox's network namespace.
///
/// # Panics
///
/// Panics if a built request does not fit the 1 KiB message buffer; both
/// requests are fixed-size and a few dozen bytes long, so this cannot happen.
pub fn loopback_setup() {
    let mut buffer = [0u8; 1024];
    // The sequence space of the socket opened below.
    let mut seq = RtnlSeq::default();
    // struct sockaddr_nl src_addr = { AF_NETLINK, 0 }; src_addr.nl_pid = getpid ();
    let src_addr = SocketAddrNetlink::new(getpid(), 0);

    // SAFETY: `if_nametoindex` reads the NUL-terminated string it is given and
    // returns an integer; the literal is a valid C string. `rustix` has no
    // equivalent, so this stays on libc.
    let if_loopback = unsafe { libc::if_nametoindex(c"lo".as_ptr()) };
    // if_nametoindex() reports failure as 0, and an ifindex is a positive
    // kernel `int`; the C stored the result in an int and rejected `<= 0`,
    // which rejects exactly the same set of values.
    if if_loopback == 0 || c_int::try_from(if_loopback).is_err() {
        utils::die_with_error("loopback: Failed to look up lo", io::Error::last_os_error());
    }

    // socket (PF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE). rustix
    // spells NETLINK_ROUTE (== 0) as the `None` protocol. The returned
    // `OwnedFd` stands in for the C `cleanup_fd` attribute: it closes the
    // socket on scope exit.
    let rtnl_fd = socket_with(
        AddressFamily::NETLINK,
        SocketType::RAW,
        SocketFlags::CLOEXEC,
        None,
    )
    .unwrap_or_else(|e| {
        utils::die_with_error("loopback: Failed to create NETLINK_ROUTE socket", e)
    });

    bind(&rtnl_fd, &src_addr).unwrap_or_else(|e| {
        utils::die_with_error("loopback: Failed to bind NETLINK_ROUTE socket", e)
    });

    rtnl_setup_request(
        &mut buffer,
        libc::RTM_NEWADDR,
        NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK,
        IFADDRMSG_SIZE,
        &mut seq,
    );

    // addmsg = NLMSG_DATA (header)
    let addmsg = NLMSG_DATA_OFF;
    buffer[addmsg + IFADDRMSG_FAMILY_OFF] = AF_INET;
    buffer[addmsg + IFADDRMSG_PREFIXLEN_OFF] = 8;
    buffer[addmsg + IFADDRMSG_FLAGS_OFF] = IFA_F_PERMANENT;
    buffer[addmsg + IFADDRMSG_SCOPE_OFF] = libc::RT_SCOPE_HOST;
    write_u32(&mut buffer, addmsg + IFADDRMSG_INDEX_OFF, if_loopback);

    // ip_addr->s_addr = htonl (INADDR_LOOPBACK): the big-endian 127.0.0.1
    // stored as native bytes, i.e. 7f 00 00 01 on the wire.
    let ip_addr = add_rta(&mut buffer, libc::IFA_LOCAL, IN_ADDR_SIZE);
    write_u32(&mut buffer, ip_addr, libc::INADDR_LOOPBACK.to_be());

    let ip_addr = add_rta(&mut buffer, libc::IFA_ADDRESS, IN_ADDR_SIZE);
    write_u32(&mut buffer, ip_addr, libc::INADDR_LOOPBACK.to_be());

    assert!(nlmsg_len(&buffer) < buffer.len());

    rtnl_do_request(rtnl_fd.as_fd(), &buffer)
        .unwrap_or_else(|e| utils::die_with_error("loopback: Failed RTM_NEWADDR", e));

    rtnl_setup_request(
        &mut buffer,
        libc::RTM_NEWLINK,
        NLM_F_ACK,
        IFINFOMSG_SIZE,
        &mut seq,
    );

    // infomsg = NLMSG_DATA (header)
    let infomsg = NLMSG_DATA_OFF;
    buffer[infomsg + IFINFOMSG_FAMILY_OFF] = AF_UNSPEC;
    write_u16(&mut buffer, infomsg + IFINFOMSG_TYPE_OFF, 0);
    write_u32(&mut buffer, infomsg + IFINFOMSG_INDEX_OFF, if_loopback);
    write_u32(&mut buffer, infomsg + IFINFOMSG_FLAGS_OFF, IFF_UP);
    write_u32(&mut buffer, infomsg + IFINFOMSG_CHANGE_OFF, IFF_UP);

    assert!(nlmsg_len(&buffer) < buffer.len());

    rtnl_do_request(rtnl_fd.as_fd(), &buffer)
        .unwrap_or_else(|e| utils::die_with_error("loopback: Failed RTM_NEWLINK", e));

    // cleanup_fd handler: close the netlink socket on scope exit.
    drop(rtnl_fd);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_add_rta() {
        let mut buf = [0u8; 256];

        // Start with just the (aligned) netlink header present.
        set_nlmsg_len(&mut buf, NLMSG_HDRLEN);

        let size1 = IN_ADDR_SIZE;
        let data1 = add_rta(&mut buf, libc::IFA_LOCAL, size1);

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
        let data2 = add_rta(&mut buf, libc::IFA_ADDRESS, size2);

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
        let mut buffer = [0u8; 1024];
        let if_loopback: u32 = 1;

        // A fresh sequence space per test: the number is now deterministic
        // rather than whatever a shared counter happened to be sitting at.
        let mut seq_space = RtnlSeq::default();
        rtnl_setup_request(
            &mut buffer,
            libc::RTM_NEWADDR,
            NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK,
            IFADDRMSG_SIZE,
            &mut seq_space,
        );
        let seq = read_u32(&buffer, NLMSGHDR_SEQ_OFF);
        assert_eq!(seq, 0, "the first request on a socket is sequence 0");

        let addmsg = NLMSG_DATA_OFF;
        buffer[addmsg + IFADDRMSG_FAMILY_OFF] = AF_INET;
        buffer[addmsg + IFADDRMSG_PREFIXLEN_OFF] = 8;
        buffer[addmsg + IFADDRMSG_FLAGS_OFF] = IFA_F_PERMANENT;
        buffer[addmsg + IFADDRMSG_SCOPE_OFF] = libc::RT_SCOPE_HOST;
        write_u32(&mut buffer, addmsg + IFADDRMSG_INDEX_OFF, if_loopback);

        let ip_addr = add_rta(&mut buffer, libc::IFA_LOCAL, IN_ADDR_SIZE);
        write_u32(&mut buffer, ip_addr, libc::INADDR_LOOPBACK.to_be());
        let ip_addr = add_rta(&mut buffer, libc::IFA_ADDRESS, IN_ADDR_SIZE);
        write_u32(&mut buffer, ip_addr, libc::INADDR_LOOPBACK.to_be());

        // 16 (nlmsghdr) + 8 (ifaddrmsg) + 8 (IFA_LOCAL) + 8 (IFA_ADDRESS)
        assert_eq!(nlmsg_len(&buffer), 40);

        let mut expected = Vec::new();
        // struct nlmsghdr
        expected.extend_from_slice(&40u32.to_ne_bytes()); // nlmsg_len
        expected.extend_from_slice(&libc::RTM_NEWADDR.to_ne_bytes()); // nlmsg_type
        expected.extend_from_slice(
            &u16::try_from(
                libc::NLM_F_REQUEST | libc::NLM_F_CREATE | libc::NLM_F_EXCL | libc::NLM_F_ACK,
            )
            .unwrap()
            .to_ne_bytes(),
        ); // nlmsg_flags
        expected.extend_from_slice(&seq.to_ne_bytes()); // nlmsg_seq
        expected.extend_from_slice(&getpid().to_ne_bytes()); // nlmsg_pid
                                                             // struct ifaddrmsg
        expected.push(u8::try_from(libc::AF_INET).unwrap()); // ifa_family
        expected.push(8); // ifa_prefixlen
        expected.push(u8::try_from(libc::IFA_F_PERMANENT).unwrap()); // ifa_flags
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
        let mut buffer = [0u8; 1024];
        let if_loopback: u32 = 1;

        let mut seq_space = RtnlSeq::default();
        rtnl_setup_request(
            &mut buffer,
            libc::RTM_NEWLINK,
            NLM_F_ACK,
            IFINFOMSG_SIZE,
            &mut seq_space,
        );
        let seq = read_u32(&buffer, NLMSGHDR_SEQ_OFF);
        assert_eq!(seq, 0, "the first request on a socket is sequence 0");

        let infomsg = NLMSG_DATA_OFF;
        buffer[infomsg + IFINFOMSG_FAMILY_OFF] = AF_UNSPEC;
        write_u16(&mut buffer, infomsg + IFINFOMSG_TYPE_OFF, 0);
        write_u32(&mut buffer, infomsg + IFINFOMSG_INDEX_OFF, if_loopback);
        write_u32(&mut buffer, infomsg + IFINFOMSG_FLAGS_OFF, IFF_UP);
        write_u32(&mut buffer, infomsg + IFINFOMSG_CHANGE_OFF, IFF_UP);

        // 16 (nlmsghdr) + 16 (ifinfomsg)
        assert_eq!(nlmsg_len(&buffer), 32);

        let mut expected = Vec::new();
        expected.extend_from_slice(&32u32.to_ne_bytes()); // nlmsg_len
        expected.extend_from_slice(&libc::RTM_NEWLINK.to_ne_bytes()); // nlmsg_type
        expected.extend_from_slice(
            &u16::try_from(libc::NLM_F_REQUEST | libc::NLM_F_ACK)
                .unwrap()
                .to_ne_bytes(), // nlmsg_flags
        );
        expected.extend_from_slice(&seq.to_ne_bytes()); // nlmsg_seq
        expected.extend_from_slice(&getpid().to_ne_bytes()); // nlmsg_pid
        expected.push(u8::try_from(libc::AF_UNSPEC).unwrap()); // ifi_family
        expected.push(0); // __ifi_pad
        expected.extend_from_slice(&0u16.to_ne_bytes()); // ifi_type
        expected.extend_from_slice(&1i32.to_ne_bytes()); // ifi_index
        let iff_up = u32::try_from(libc::IFF_UP).unwrap();
        expected.extend_from_slice(&iff_up.to_ne_bytes()); // ifi_flags
        expected.extend_from_slice(&iff_up.to_ne_bytes()); // ifi_change

        assert_eq!(&buffer[..32], &expected[..]);
    }

    // Each socket's sequence space starts at 0 and advances by one for every
    // request, and two spaces are independent of one another -- which is what
    // makes a reply matchable to the request that asked for it.
    #[test]
    fn test_seq_counter_increments() {
        let mut buffer = [0u8; 1024];
        let mut seq_space = RtnlSeq::default();

        rtnl_setup_request(
            &mut buffer,
            libc::RTM_NEWLINK,
            0,
            IFINFOMSG_SIZE,
            &mut seq_space,
        );
        assert_eq!(read_u32(&buffer, NLMSGHDR_SEQ_OFF), 0);
        rtnl_setup_request(
            &mut buffer,
            libc::RTM_NEWLINK,
            0,
            IFINFOMSG_SIZE,
            &mut seq_space,
        );
        assert_eq!(read_u32(&buffer, NLMSGHDR_SEQ_OFF), 1);

        // A second socket numbers its own requests from scratch.
        let mut other = RtnlSeq::default();
        rtnl_setup_request(
            &mut buffer,
            libc::RTM_NEWLINK,
            0,
            IFINFOMSG_SIZE,
            &mut other,
        );
        assert_eq!(read_u32(&buffer, NLMSGHDR_SEQ_OFF), 0);
    }

    // The counter wraps rather than panicking on overflow, as the C `counter++`
    // on a `uint32_t` did.
    #[test]
    fn test_seq_counter_wraps() {
        let mut seq_space = RtnlSeq(u32::MAX);
        assert_eq!(seq_space.next(), u32::MAX);
        assert_eq!(seq_space.next(), 0);
    }
}
