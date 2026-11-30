use std::collections::HashSet;
use std::ffi::CString;

use nix::unistd::{Gid, Group, Uid, User, getgrouplist};
use pidmon_core::AuthTier;
use tracing::warn;

/// Kernel-verified Unix domain socket peer credentials (`SO_PEERCRED`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCred {
    pub uid: u32,
    pub gid: u32,
    pub pid: Option<i32>,
}

/// Two-tier `SO_PEERCRED` authorization policy for local IPC clients.
#[derive(Debug, Clone)]
pub struct AuthPolicy {
    daemon_uid: u32,
    read_gid: Option<u32>,
    read_members: HashSet<String>,
    admin_gid: Option<u32>,
    admin_members: HashSet<String>,
}

impl AuthPolicy {
    /// Resolves configured Unix group IDs and member lists from the host database.
    pub fn from_host(read_group: &str, admin_group: &str) -> Self {
        let daemon_uid = Uid::effective().as_raw();
        let (read_gid, read_members) = lookup_group(read_group);
        let (admin_gid, admin_members) = lookup_group(admin_group);

        if daemon_uid == 0 && read_gid.is_none() {
            warn!(
                group = read_group,
                "read_group not found on host; falling back to root-only socket permissions"
            );
        }

        Self {
            daemon_uid,
            read_gid,
            read_members,
            admin_gid,
            admin_members,
        }
    }

    /// Constructs an authorization policy with explicit IDs and member sets.
    pub fn new(
        daemon_uid: u32,
        read_gid: Option<u32>,
        read_members: HashSet<String>,
        admin_gid: Option<u32>,
        admin_members: HashSet<String>,
    ) -> Self {
        Self {
            daemon_uid,
            read_gid,
            read_members,
            admin_gid,
            admin_members,
        }
    }

    pub const fn is_root_mode(&self) -> bool {
        self.daemon_uid == 0
    }

    pub const fn read_gid(&self) -> Option<u32> {
        self.read_gid
    }

    /// Resolves peer group memberships on the host and returns the granted `AuthTier`.
    pub fn authorize_host_peer(&self, peer: PeerCred) -> Option<AuthTier> {
        if !self.is_root_mode() {
            return self.authorize(peer, None, &[]);
        }

        if peer.uid == 0 {
            return Some(AuthTier::Control);
        }

        let (username, supp_gids) = lookup_peer_identity(peer.uid, peer.gid);
        self.authorize(peer, username.as_deref(), &supp_gids)
    }

    /// Pure authorization decision evaluated against peer credentials and resolved groups.
    pub fn authorize(
        &self,
        peer: PeerCred,
        peer_username: Option<&str>,
        supplementary_gids: &[u32],
    ) -> Option<AuthTier> {
        // Non-root daemon mode enforces strict same-UID isolation.
        if self.daemon_uid != 0 {
            return (peer.uid == self.daemon_uid).then_some(AuthTier::Control);
        }

        if peer.uid == 0 {
            return Some(AuthTier::Control);
        }

        if matches_group(
            self.admin_gid,
            &self.admin_members,
            peer.gid,
            peer_username,
            supplementary_gids,
        ) {
            return Some(AuthTier::Control);
        }

        if matches_group(
            self.read_gid,
            &self.read_members,
            peer.gid,
            peer_username,
            supplementary_gids,
        ) {
            return Some(AuthTier::ReadOnly);
        }

        None
    }
}

fn matches_group(
    target_gid: Option<u32>,
    target_members: &HashSet<String>,
    peer_gid: u32,
    peer_username: Option<&str>,
    supplementary_gids: &[u32],
) -> bool {
    if let Some(gid) = target_gid
        && (peer_gid == gid || supplementary_gids.contains(&gid))
    {
        return true;
    }

    peer_username.is_some_and(|name| target_members.contains(name))
}

fn lookup_group(name: &str) -> (Option<u32>, HashSet<String>) {
    match Group::from_name(name) {
        Ok(Some(group)) => {
            let members = group.mem.into_iter().collect();
            (Some(group.gid.as_raw()), members)
        }
        Ok(None) => (None, HashSet::new()),
        Err(err) => {
            warn!(group = name, error = %err, "failed to resolve Unix group");
            (None, HashSet::new())
        }
    }
}

fn lookup_peer_identity(uid: u32, primary_gid: u32) -> (Option<String>, Vec<u32>) {
    let Ok(Some(user)) = User::from_uid(Uid::from_raw(uid)) else {
        return (None, Vec::new());
    };

    let Ok(c_name) = CString::new(user.name.as_str()) else {
        return (Some(user.name), Vec::new());
    };

    let gids = getgrouplist(&c_name, Gid::from_raw(primary_gid))
        .map(|list| list.into_iter().map(Gid::as_raw).collect())
        .unwrap_or_default();

    (Some(user.name), gids)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root_policy() -> AuthPolicy {
        let mut read_members = HashSet::new();
        read_members.insert("observer".to_string());
        let mut admin_members = HashSet::new();
        admin_members.insert("operator".to_string());

        AuthPolicy::new(0, Some(900), read_members, Some(901), admin_members)
    }

    #[test]
    fn root_peer_always_gets_control_tier() {
        let policy = root_policy();
        let peer = PeerCred {
            uid: 0,
            gid: 0,
            pid: Some(100),
        };
        assert_eq!(
            policy.authorize(peer, Some("root"), &[]),
            Some(AuthTier::Control)
        );
    }

    #[test]
    fn admin_group_grants_control_via_primary_supplementary_or_member() {
        let policy = root_policy();

        let by_primary = PeerCred {
            uid: 1000,
            gid: 901,
            pid: Some(101),
        };
        assert_eq!(
            policy.authorize(by_primary, None, &[]),
            Some(AuthTier::Control)
        );

        let by_supp = PeerCred {
            uid: 1000,
            gid: 1000,
            pid: Some(102),
        };
        assert_eq!(
            policy.authorize(by_supp, Some("alice"), &[1000, 901]),
            Some(AuthTier::Control)
        );

        let by_member = PeerCred {
            uid: 1001,
            gid: 1001,
            pid: Some(103),
        };
        assert_eq!(
            policy.authorize(by_member, Some("operator"), &[1001]),
            Some(AuthTier::Control)
        );
    }

    #[test]
    fn read_group_grants_read_only_and_control_takes_precedence() {
        let policy = root_policy();

        let reader = PeerCred {
            uid: 1002,
            gid: 1002,
            pid: Some(104),
        };
        assert_eq!(
            policy.authorize(reader, Some("observer"), &[900]),
            Some(AuthTier::ReadOnly)
        );

        let both = PeerCred {
            uid: 1003,
            gid: 900,
            pid: Some(105),
        };
        assert_eq!(
            policy.authorize(both, Some("dual"), &[900, 901]),
            Some(AuthTier::Control)
        );
    }

    #[test]
    fn unauthorized_peer_is_rejected_in_root_mode() {
        let policy = root_policy();
        let stranger = PeerCred {
            uid: 1050,
            gid: 1050,
            pid: Some(106),
        };
        assert_eq!(policy.authorize(stranger, Some("nobody"), &[1050]), None);
    }

    #[test]
    fn non_root_dev_mode_allows_only_same_uid() {
        let policy = AuthPolicy::new(1000, Some(900), HashSet::new(), Some(901), HashSet::new());

        let same_uid = PeerCred {
            uid: 1000,
            gid: 1000,
            pid: Some(200),
        };
        assert_eq!(
            policy.authorize(same_uid, None, &[]),
            Some(AuthTier::Control)
        );

        let other_uid = PeerCred {
            uid: 1001,
            gid: 901,
            pid: Some(201),
        };
        assert_eq!(policy.authorize(other_uid, None, &[901]), None);

        let root_peer = PeerCred {
            uid: 0,
            gid: 0,
            pid: Some(202),
        };
        assert_eq!(policy.authorize(root_peer, None, &[]), None);
    }
}
