//! SSH transport for pvekube. The russh-backed implementation lands with M0;
//! this crate currently defines the addressing types shared by the planner.

use std::net::IpAddr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshTarget {
    pub user: String,
    pub host: IpAddr,
    pub port: u16,
}

impl SshTarget {
    pub fn new(user: impl Into<String>, host: IpAddr) -> Self {
        Self {
            user: user.into(),
            host,
            port: 22,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_to_port_22() {
        let target = SshTarget::new("kube", "192.168.10.11".parse().unwrap());
        assert_eq!(target.port, 22);
        assert_eq!(target.user, "kube");
    }
}
