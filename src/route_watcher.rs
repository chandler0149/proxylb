#[cfg(target_os = "linux")]
pub fn start_route_watcher(
    ancillary_handle: &tokio::runtime::Handle,
    tx: tokio::sync::watch::Sender<u64>,
) {
    ancillary_handle.spawn_blocking(move || {
        unsafe {
            let fd = libc::socket(libc::AF_NETLINK, libc::SOCK_RAW, libc::NETLINK_ROUTE);
            if fd < 0 {
                tracing::warn!("Failed to create netlink socket for route monitoring");
                return;
            }

            let mut addr: libc::sockaddr_nl = std::mem::zeroed();
            addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
            // RTMGRP_IPV4_ROUTE (0x40) | RTMGRP_IPV6_ROUTE (0x80)
            addr.nl_groups = 0x40 | 0x80;

            let addr_ptr = &addr as *const libc::sockaddr_nl as *const libc::sockaddr;
            let addr_len = std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;

            if libc::bind(fd, addr_ptr, addr_len) < 0 {
                tracing::warn!("Failed to bind netlink socket for route monitoring");
                libc::close(fd);
                return;
            }

            let mut epoch = 0u64;
            let mut buf = [0u8; 4096];
            let mut last_send = std::time::Instant::now() - std::time::Duration::from_secs(1);
            loop {
                let n = libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0);
                if n <= 0 {
                    libc::close(fd);
                    break;
                }

                let mut changed = false;
                let mut offset = 0;
                while offset + std::mem::size_of::<libc::nlmsghdr>() <= n as usize {
                    let nlh = &*(buf.as_ptr().add(offset) as *const libc::nlmsghdr);
                    if nlh.nlmsg_len < std::mem::size_of::<libc::nlmsghdr>() as u32 {
                        break;
                    }
                    let mtype = nlh.nlmsg_type;
                    if mtype == libc::RTM_NEWROUTE || mtype == libc::RTM_DELROUTE {
                        #[repr(C)]
                        struct RtMsg {
                            rtm_family: u8,
                            rtm_dst_len: u8,
                            rtm_src_len: u8,
                            rtm_tos: u8,
                            rtm_table: u8,
                            rtm_protocol: u8,
                            rtm_scope: u8,
                            rtm_type: u8,
                            rtm_flags: u32,
                        }
                        const RT_TABLE_LOCAL: u8 = 255;
                        const RTN_UNICAST: u8 = 1;
                        const RTM_F_CLONED: u32 = 0x200;

                        let hdr_size = std::mem::size_of::<libc::nlmsghdr>();
                        let rtm_size = std::mem::size_of::<RtMsg>();
                        if (nlh.nlmsg_len as usize) >= hdr_size + rtm_size
                            && offset + hdr_size + rtm_size <= n as usize
                        {
                            let rtm = std::ptr::read_unaligned(
                                buf.as_ptr().add(offset + hdr_size) as *const RtMsg,
                            );
                            // Ignore kernel-cloned cache/PMTU routes, local table, and non-unicast routes
                            // so routine IPv6/TCP route cache churn does not repeatedly drain pools.
                            let is_cloned = (rtm.rtm_flags & RTM_F_CLONED) != 0;
                            let is_local_table =
                                rtm.rtm_table == RT_TABLE_LOCAL || rtm.rtm_table == 0;
                            if !is_cloned && !is_local_table && rtm.rtm_type == RTN_UNICAST {
                                tracing::info!(
                                    "OS route change detected (type: {}, table: {})",
                                    mtype,
                                    rtm.rtm_table
                                );
                                changed = true;
                                break;
                            }
                        }
                    }
                    offset += (nlh.nlmsg_len as usize + 3) & !3; // ALIGN
                }

                // Debounce: coalesce bursts of route events within 200ms.
                if changed && last_send.elapsed() >= std::time::Duration::from_millis(200) {
                    last_send = std::time::Instant::now();
                    epoch += 1;
                    if tx.send(epoch).is_err() {
                        libc::close(fd);
                        break;
                    }
                }
            }
        }
    });
}

#[cfg(target_os = "macos")]
pub fn start_route_watcher(
    ancillary_handle: &tokio::runtime::Handle,
    tx: tokio::sync::watch::Sender<u64>,
) {
    ancillary_handle.spawn_blocking(move || unsafe {
        let fd = libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, libc::AF_UNSPEC);
        if fd < 0 {
            tracing::warn!("Failed to create routing socket for route monitoring");
            return;
        }

        let mut epoch = 0u64;
        let mut buf = [0u8; 4096];
        let mut last_send = std::time::Instant::now() - std::time::Duration::from_secs(1);
        loop {
            let n = libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0);
            if n <= 0 {
                libc::close(fd);
                break;
            }

            let mut changed = false;
            if n as usize >= std::mem::size_of::<libc::rt_msghdr>() {
                // Read unaligned to avoid panics, as the stack `buf` may not be properly aligned
                let rtm = std::ptr::read_unaligned(buf.as_ptr() as *const libc::rt_msghdr);
                let mtype = rtm.rtm_type as i32;
                if mtype == libc::RTM_ADD || mtype == libc::RTM_DELETE {
                    let flags = rtm.rtm_flags;
                    // Ignore ARP/NDP cache entries, cloned routes (e.g. for TCP), cloning template
                    // routes, multicast and broadcast routes.
                    // These happen constantly during normal operation and do not affect our proxy routing.
                    let ignore_mask = libc::RTF_LLINFO
                        | libc::RTF_WASCLONED
                        | libc::RTF_CLONING
                        | libc::RTF_MULTICAST
                        | libc::RTF_BROADCAST
                        | libc::RTF_LOCAL
                        | 0x2000000; // RTF_CONDEMNED
                    if (flags & ignore_mask) == 0 {
                        changed = true;
                    }
                }
            }

            // Debounce: coalesce bursts of route events within 200ms.
            if changed && last_send.elapsed() >= std::time::Duration::from_millis(200) {
                tracing::info!("OS route change detected (triggered health check)");
                last_send = std::time::Instant::now();
                epoch += 1;
                if tx.send(epoch).is_err() {
                    libc::close(fd);
                    break;
                }
            }
        }
    });
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn start_route_watcher(
    _ancillary_handle: &tokio::runtime::Handle,
    _tx: tokio::sync::watch::Sender<u64>,
) {
}
