# network.c

> [spec:bubblewrap:def:network.add-rta-fn]
> static void * add_rta (struct nlmsghdr *header, int type, size_t size)

> [spec:bubblewrap:sem:network.add-rta-fn]
> Appends a single rtnetlink attribute (`struct rtattr`) of the given
> `type` carrying `size` bytes of payload to the netlink message pointed
> to by `header`, and returns a pointer to that payload region so the
> caller can fill it in.
>
> Compute `rta_size = RTA_LENGTH(size)`, i.e. the size of the aligned
> `struct rtattr` header (`RTA_ALIGN(sizeof(struct rtattr))`, which is
> 4 bytes) plus `size` bytes of payload — NOT rounded up at the tail.
>
> Locate the destination for the new attribute at
> `(char *)header + NLMSG_ALIGN(header->nlmsg_len)`, i.e. immediately
> after the current message contents rounded up to the 4-byte netlink
> alignment boundary. Cast that address to `struct rtattr *`.
>
> Write the attribute header fields: `rta->rta_type = type` and
> `rta->rta_len = rta_size` (the unaligned length including the rtattr
> header, per rtnetlink convention).
>
> Advance the message length to account for the attribute:
> `header->nlmsg_len = NLMSG_ALIGN(header->nlmsg_len) + rta_size`. Note
> this leaves `nlmsg_len` unaligned at its tail (equal to the aligned
> prior length plus the unaligned `rta_size`); a subsequent `add_rta`
> call re-aligns via `NLMSG_ALIGN` before writing.
>
> Return `RTA_DATA(rta)`, the pointer just past the aligned rtattr
> header (`(char *)rta + RTA_ALIGN(sizeof(struct rtattr))`), where the
> caller writes the `size` bytes of payload.

> [spec:bubblewrap:def:network.loopback-setup-fn]
> void loopback_setup (void)

> [spec:bubblewrap:sem:network.loopback-setup-fn]
> Brings up the loopback interface `lo` inside the current network
> namespace by (a) assigning it the IPv4 address 127.0.0.1/8 and (b)
> setting its IFF_UP flag, both via rtnetlink over a NETLINK_ROUTE
> socket. Returns nothing; any failure aborts the whole process via
> `die_with_error` (this function is not fail-soft).
>
> Declare a 1024-byte `buffer` for building requests, and a source
> netlink address `src_addr` initialised as `{ .nl_family = AF_NETLINK,
> .nl_pad = 0 }`. The rtnl file descriptor is held in a
> `cleanup_fd`-attributed variable initialised to -1, so it is closed
> automatically on scope exit.
>
> Set `src_addr.nl_pid = getpid()` (bind the socket to this process's
> PID as the netlink port id).
>
> Look up the interface index of `lo` with `if_nametoindex("lo")`,
> stored as an int `if_loopback`. If the result is <= 0, call
> `die_with_error("loopback: Failed to look up lo")`.
>
> Create the netlink socket:
> `socket(PF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE)`. If it
> returns < 0, `die_with_error("loopback: Failed to create
> NETLINK_ROUTE socket")`.
>
> Bind the socket to `src_addr` (length `sizeof(struct sockaddr_nl)`).
> If `bind` returns < 0, `die_with_error("loopback: Failed to bind
> NETLINK_ROUTE socket")`.
>
> First request — assign the address. Build a request into `buffer` via
> `rtnl_setup_request(buffer, RTM_NEWADDR, NLM_F_CREATE | NLM_F_EXCL |
> NLM_F_ACK, sizeof(struct ifaddrmsg))`. Treat `NLMSG_DATA(header)` as a
> `struct ifaddrmsg *` and fill it: `ifa_family = AF_INET`,
> `ifa_prefixlen = 8`, `ifa_flags = IFA_F_PERMANENT`, `ifa_scope =
> RT_SCOPE_HOST`, `ifa_index = if_loopback`. Then append two rtnetlink
> attributes via `add_rta`, each of size `sizeof(struct in_addr)` (4
> bytes): one of type IFA_LOCAL and one of type IFA_ADDRESS. Into each
> returned payload write `s_addr = htonl(INADDR_LOOPBACK)` (i.e.
> 127.0.0.1 in network byte order). Assert `header->nlmsg_len <
> sizeof(buffer)`. Send it with `rtnl_do_request(rtnl_fd, header)`; if
> that returns non-zero, `die_with_error("loopback: Failed
> RTM_NEWADDR")`.
>
> Second request — bring the link up. Reuse `buffer` via
> `rtnl_setup_request(buffer, RTM_NEWLINK, NLM_F_ACK, sizeof(struct
> ifinfomsg))`. Treat `NLMSG_DATA(header)` as a `struct ifinfomsg *` and
> fill it: `ifi_family = AF_UNSPEC`, `ifi_type = 0`, `ifi_index =
> if_loopback`, `ifi_flags = IFF_UP`, `ifi_change = IFF_UP` (the change
> mask selects only the IFF_UP bit for modification). No attributes are
> appended. Assert `header->nlmsg_len < sizeof(buffer)`. Send it with
> `rtnl_do_request(rtnl_fd, header)`; if non-zero, `die_with_error(
> "loopback: Failed RTM_NEWLINK")`.
>
> On normal completion the socket is closed by the `cleanup_fd`
> handler.

> [spec:bubblewrap:def:network.rtnl-do-request-fn]
> static int rtnl_do_request (int rtnl_fd, struct nlmsghdr *header)

> [spec:bubblewrap:sem:network.rtnl-do-request-fn]
> Performs one complete rtnetlink request/reply round trip on `rtnl_fd`
> for the message `header`.
>
> Call `rtnl_send_request(rtnl_fd, header)`; if it returns non-zero
> (i.e. != 0), return -1.
>
> Otherwise call `rtnl_read_reply(rtnl_fd, header->nlmsg_seq)`, passing
> the sequence number that was stored in the outgoing header so the
> reply can be matched to this request; if it returns non-zero, return
> -1.
>
> On success return 0.

> [spec:bubblewrap:def:network.rtnl-read-reply-fn]
> static int rtnl_read_reply (int rtnl_fd, unsigned int seq_nr)

> [spec:bubblewrap:sem:network.rtnl-read-reply-fn]
> Reads and parses netlink reply datagrams from `rtnl_fd` until a
> terminal message for sequence number `seq_nr` is seen. Returns 0 on
> success (an ACK/error-zero or a DONE), or -1 on any error or mismatch.
>
> Use a fixed 1024-byte `buffer`. Loop indefinitely:
>
> Receive one datagram: `received = recv(rtnl_fd, buffer,
> sizeof(buffer), 0)`, retried on EINTR (TEMP_FAILURE_RETRY). If
> `received < 0`, return -1.
>
> Set a cursor `rheader` = `(struct nlmsghdr *)buffer` and iterate over
> the netlink messages packed in the received bytes while `received >=
> NLMSG_HDRLEN` (i.e. at least a full netlink header remains):
>
> - If `rheader->nlmsg_seq != seq_nr`, return -1 (reply does not match
>   the request we sent).
> - If `(pid_t)rheader->nlmsg_pid != getpid()`, return -1 (not
>   addressed to this process's netlink port id).
> - If `rheader->nlmsg_type == NLMSG_ERROR`: interpret `NLMSG_DATA(
>   rheader)` as a `uint32_t *err` (the leading error field of `struct
>   nlmsgerr`). If `*err == 0` this is a positive ACK, return 0;
>   otherwise return -1. (Note: the raw 32-bit value is tested against
>   zero, not negated as the conventional `-errno`.)
> - If `rheader->nlmsg_type == NLMSG_DONE`, return 0.
> - Otherwise advance to the next message with `NLMSG_NEXT(rheader,
>   received)`, which moves `rheader` past the current message
>   (aligned) and decrements `received` accordingly, then continue the
>   inner loop.
>
> If the inner loop drains all messages in the datagram without hitting
> a terminal case, fall back to the outer loop and `recv` again.

> [spec:bubblewrap:def:network.rtnl-send-request-fn]
> static int rtnl_send_request (int rtnl_fd, struct nlmsghdr *header)

> [spec:bubblewrap:sem:network.rtnl-send-request-fn]
> Sends the already-built netlink message `header` on `rtnl_fd` to the
> kernel.
>
> Prepare a destination address `dst_addr` = `struct sockaddr_nl {
> .nl_family = AF_NETLINK, .nl_pad = 0 }` (all other fields, notably
> `nl_pid = 0`, meaning the kernel).
>
> Call `sendto(rtnl_fd, header, header->nlmsg_len, 0, (struct sockaddr
> *)&dst_addr, sizeof(dst_addr))`, retried on EINTR
> (TEMP_FAILURE_RETRY). The number of bytes sent equals the message's
> own `nlmsg_len`.
>
> If the result is < 0, return -1. Otherwise return 0.

> [spec:bubblewrap:def:network.rtnl-setup-request-fn]
> static struct nlmsghdr * rtnl_setup_request (char *buffer, int type, int flags, size_t size)

> [spec:bubblewrap:sem:network.rtnl-setup-request-fn]
> Initialises a netlink request message in the caller-provided `buffer`
> and returns it as a `struct nlmsghdr *`. `type` is the netlink message
> type (e.g. RTM_NEWADDR, RTM_NEWLINK), `flags` the extra request flags,
> and `size` the size of the family-specific payload struct that follows
> the netlink header (e.g. `sizeof(struct ifaddrmsg)`).
>
> Compute `len = NLMSG_LENGTH(size)` = `NLMSG_ALIGN(NLMSG_HDRLEN) +
> size`, i.e. the aligned netlink header length plus the payload struct.
>
> Maintain a function-local `static uint32_t counter` initialised to 0;
> it persists across calls and supplies monotonically increasing
> sequence numbers.
>
> Zero the first `len` bytes of `buffer` with `memset(buffer, 0, len)`.
>
> Cast `buffer` to `struct nlmsghdr *header` and set the header fields:
> `nlmsg_len = len`; `nlmsg_type = type`; `nlmsg_flags = flags |
> NLM_F_REQUEST` (NLM_F_REQUEST is always OR'd in); `nlmsg_seq =
> counter++` (assign current counter value, then post-increment);
> `nlmsg_pid = getpid()`.
>
> Return `header`. The caller then fills the payload struct at
> `NLMSG_DATA(header)` and may append attributes via `add_rta`.

