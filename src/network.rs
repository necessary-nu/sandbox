// Port of network.c: rtnetlink loopback bring-up. Syscalls go through `libc`
// in `unsafe` blocks mirroring the C; the kernel NLMSG_*/RTA_* accessor macros
// are hand-rolled below since `libc` does not expose them.

use crate::utils;

use std::ffi::{c_int, c_uint, c_ushort, c_void};
use std::sync::atomic::{AtomicU32, Ordering};

fn errno() -> c_int {
    unsafe { *libc::__errno_location() }
}

// Retry a syscall returning ssize_t on EINTR (mirrors TEMP_FAILURE_RETRY).
fn tfr_ssize(mut f: impl FnMut() -> libc::ssize_t) -> libc::ssize_t {
    loop {
        let r = f();
        if r == -1 && errno() == libc::EINTR {
            continue;
        }
        return r;
    }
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

const NLMSG_HDRLEN: usize = nlmsg_align(std::mem::size_of::<libc::nlmsghdr>());

const fn nlmsg_length(size: usize) -> usize {
    nlmsg_align(NLMSG_HDRLEN) + size
}

const fn rta_length(len: usize) -> usize {
    rta_align(std::mem::size_of::<libc::rtattr>()) + len
}

// NLMSG_DATA(nlh): the payload just past the aligned netlink header.
unsafe fn nlmsg_data(nlh: *mut libc::nlmsghdr) -> *mut c_void {
    (nlh as *mut u8).add(NLMSG_HDRLEN) as *mut c_void
}

// RTA_DATA(rta): the payload just past the aligned rtattr header.
unsafe fn rta_data(rta: *mut libc::rtattr) -> *mut c_void {
    (rta as *mut u8).add(rta_align(std::mem::size_of::<libc::rtattr>())) as *mut c_void
}

// NLMSG_NEXT(nlh, len): advance past the current (aligned) message and
// decrement the remaining length accordingly.
unsafe fn nlmsg_next(nlh: *mut libc::nlmsghdr, len: &mut libc::ssize_t) -> *mut libc::nlmsghdr {
    let aligned = nlmsg_align((*nlh).nlmsg_len as usize);
    *len -= aligned as libc::ssize_t;
    (nlh as *mut u8).add(aligned) as *mut libc::nlmsghdr
}

// [spec:bubblewrap:def:network.add-rta-fn]
// [spec:bubblewrap:sem:network.add-rta-fn]
unsafe fn add_rta(header: *mut libc::nlmsghdr, type_: c_int, size: usize) -> *mut c_void {
    let rta_size = rta_length(size);

    let rta =
        (header as *mut u8).add(nlmsg_align((*header).nlmsg_len as usize)) as *mut libc::rtattr;
    (*rta).rta_type = type_ as c_ushort;
    (*rta).rta_len = rta_size as c_ushort;

    (*header).nlmsg_len = (nlmsg_align((*header).nlmsg_len as usize) + rta_size) as u32;

    rta_data(rta)
}

// [spec:bubblewrap:def:network.rtnl-send-request-fn]
// [spec:bubblewrap:sem:network.rtnl-send-request-fn]
unsafe fn rtnl_send_request(rtnl_fd: c_int, header: *mut libc::nlmsghdr) -> c_int {
    let mut dst_addr: libc::sockaddr_nl = std::mem::zeroed();
    dst_addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;

    let sent = tfr_ssize(|| {
        libc::sendto(
            rtnl_fd,
            header as *const c_void,
            (*header).nlmsg_len as usize,
            0,
            &dst_addr as *const libc::sockaddr_nl as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    });
    if sent < 0 {
        return -1;
    }

    0
}

// [spec:bubblewrap:def:network.rtnl-read-reply-fn]
// [spec:bubblewrap:sem:network.rtnl-read-reply-fn]
unsafe fn rtnl_read_reply(rtnl_fd: c_int, seq_nr: c_uint) -> c_int {
    let mut buffer = [0u8; 1024];
    let mut received: libc::ssize_t;
    let mut rheader: *mut libc::nlmsghdr;

    loop {
        received =
            tfr_ssize(|| libc::recv(rtnl_fd, buffer.as_mut_ptr() as *mut c_void, buffer.len(), 0));
        if received < 0 {
            return -1;
        }

        rheader = buffer.as_mut_ptr() as *mut libc::nlmsghdr;
        while received >= NLMSG_HDRLEN as libc::ssize_t {
            if (*rheader).nlmsg_seq != seq_nr {
                return -1;
            }
            if (*rheader).nlmsg_pid as libc::pid_t != libc::getpid() {
                return -1;
            }
            if (*rheader).nlmsg_type == libc::NLMSG_ERROR as u16 {
                let err = nlmsg_data(rheader) as *mut u32;
                if *err == 0 {
                    return 0;
                }

                return -1;
            }
            if (*rheader).nlmsg_type == libc::NLMSG_DONE as u16 {
                return 0;
            }

            rheader = nlmsg_next(rheader, &mut received);
        }
    }
}

// [spec:bubblewrap:def:network.rtnl-do-request-fn]
// [spec:bubblewrap:sem:network.rtnl-do-request-fn]
unsafe fn rtnl_do_request(rtnl_fd: c_int, header: *mut libc::nlmsghdr) -> c_int {
    if rtnl_send_request(rtnl_fd, header) != 0 {
        return -1;
    }

    if rtnl_read_reply(rtnl_fd, (*header).nlmsg_seq) != 0 {
        return -1;
    }

    0
}

// [spec:bubblewrap:def:network.rtnl-setup-request-fn]
// [spec:bubblewrap:sem:network.rtnl-setup-request-fn]
unsafe fn rtnl_setup_request(
    buffer: *mut u8,
    type_: c_int,
    flags: c_int,
    size: usize,
) -> *mut libc::nlmsghdr {
    let len = nlmsg_length(size);
    static COUNTER: AtomicU32 = AtomicU32::new(0);

    std::ptr::write_bytes(buffer, 0, len);

    let header = buffer as *mut libc::nlmsghdr;
    (*header).nlmsg_len = len as u32;
    (*header).nlmsg_type = type_ as u16;
    (*header).nlmsg_flags = (flags | libc::NLM_F_REQUEST) as u16;
    (*header).nlmsg_seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    (*header).nlmsg_pid = libc::getpid() as u32;

    header
}

// [spec:bubblewrap:def:network.loopback-setup-fn]
// [spec:bubblewrap:sem:network.loopback-setup-fn]
pub fn loopback_setup() {
    unsafe {
        // The rtnl fd is held in a `cleanup_fd` variable in C, initialised to
        // -1; the `-1` sentinel is preserved here for the close guard below.
        #[allow(unused_assignments)]
        let mut rtnl_fd: c_int = -1;
        let mut buffer = [0u8; 1024];
        let mut src_addr: libc::sockaddr_nl = std::mem::zeroed();
        src_addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;

        src_addr.nl_pid = libc::getpid() as u32;

        let if_loopback = libc::if_nametoindex(c"lo".as_ptr()) as c_int;
        if if_loopback <= 0 {
            utils::die_with_error("loopback: Failed to look up lo");
        }

        rtnl_fd = libc::socket(
            libc::PF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        );
        if rtnl_fd < 0 {
            utils::die_with_error("loopback: Failed to create NETLINK_ROUTE socket");
        }

        let r = libc::bind(
            rtnl_fd,
            &src_addr as *const libc::sockaddr_nl as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        );
        if r < 0 {
            utils::die_with_error("loopback: Failed to bind NETLINK_ROUTE socket");
        }

        let mut header = rtnl_setup_request(
            buffer.as_mut_ptr(),
            libc::RTM_NEWADDR as c_int,
            libc::NLM_F_CREATE | libc::NLM_F_EXCL | libc::NLM_F_ACK,
            std::mem::size_of::<libc::ifaddrmsg>(),
        );
        let addmsg = nlmsg_data(header) as *mut libc::ifaddrmsg;

        (*addmsg).ifa_family = libc::AF_INET as u8;
        (*addmsg).ifa_prefixlen = 8;
        (*addmsg).ifa_flags = libc::IFA_F_PERMANENT as u8;
        (*addmsg).ifa_scope = libc::RT_SCOPE_HOST;
        (*addmsg).ifa_index = if_loopback as u32;

        let mut ip_addr = add_rta(
            header,
            libc::IFA_LOCAL as c_int,
            std::mem::size_of::<libc::in_addr>(),
        ) as *mut libc::in_addr;
        (*ip_addr).s_addr = libc::INADDR_LOOPBACK.to_be();

        ip_addr = add_rta(
            header,
            libc::IFA_ADDRESS as c_int,
            std::mem::size_of::<libc::in_addr>(),
        ) as *mut libc::in_addr;
        (*ip_addr).s_addr = libc::INADDR_LOOPBACK.to_be();

        assert!(((*header).nlmsg_len as usize) < buffer.len());

        if rtnl_do_request(rtnl_fd, header) != 0 {
            utils::die_with_error("loopback: Failed RTM_NEWADDR");
        }

        header = rtnl_setup_request(
            buffer.as_mut_ptr(),
            libc::RTM_NEWLINK as c_int,
            libc::NLM_F_ACK,
            std::mem::size_of::<libc::ifinfomsg>(),
        );
        let infomsg = nlmsg_data(header) as *mut libc::ifinfomsg;

        (*infomsg).ifi_family = libc::AF_UNSPEC as u8;
        (*infomsg).ifi_type = 0;
        (*infomsg).ifi_index = if_loopback;
        (*infomsg).ifi_flags = libc::IFF_UP as c_uint;
        (*infomsg).ifi_change = libc::IFF_UP as c_uint;

        assert!(((*header).nlmsg_len as usize) < buffer.len());

        if rtnl_do_request(rtnl_fd, header) != 0 {
            utils::die_with_error("loopback: Failed RTM_NEWLINK");
        }

        // cleanup_fd handler: close the netlink socket on scope exit.
        if rtnl_fd != -1 {
            libc::close(rtnl_fd);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::size_of;

    // [spec:bubblewrap:sem:network.add-rta-fn/test]
    #[test]
    fn test_add_rta() {
        // 4-byte-aligned backing storage for the netlink message.
        let mut buf = [0u32; 64];
        let header = buf.as_mut_ptr() as *mut libc::nlmsghdr;

        unsafe {
            // Start with just the (aligned) netlink header present.
            (*header).nlmsg_len = NLMSG_HDRLEN as u32;

            let size1 = size_of::<libc::in_addr>();
            let data1 = add_rta(header, libc::IFA_LOCAL as c_int, size1);

            // The first attribute sits right after the aligned header.
            let rta1 = (header as *mut u8).add(NLMSG_HDRLEN) as *mut libc::rtattr;
            assert_eq!((*rta1).rta_type, libc::IFA_LOCAL as c_ushort);
            // rta_len records the un-padded attribute length.
            assert_eq!((*rta1).rta_len as usize, rta_length(size1));

            // nlmsg_len advanced by the (aligned) attribute size.
            assert_eq!(
                (*header).nlmsg_len as usize,
                NLMSG_HDRLEN + rta_length(size1)
            );

            // The returned pointer is the attribute payload, just past the
            // aligned rtattr header.
            assert_eq!(
                data1 as *mut u8,
                (rta1 as *mut u8).add(rta_align(size_of::<libc::rtattr>()))
            );

            // A second attribute is laid out back-to-back, starting at the
            // aligned end of the first.
            let len_before = (*header).nlmsg_len as usize;
            let size2 = size_of::<libc::in_addr>();
            let data2 = add_rta(header, libc::IFA_ADDRESS as c_int, size2);

            let rta2 = (header as *mut u8).add(nlmsg_align(len_before)) as *mut libc::rtattr;
            assert_eq!((*rta2).rta_type, libc::IFA_ADDRESS as c_ushort);
            assert_eq!((*rta2).rta_len as usize, rta_length(size2));
            assert_eq!(
                (*header).nlmsg_len as usize,
                nlmsg_align(len_before) + rta_length(size2)
            );
            assert_eq!(
                data2 as *mut u8,
                (rta2 as *mut u8).add(rta_align(size_of::<libc::rtattr>()))
            );
        }
    }
}
