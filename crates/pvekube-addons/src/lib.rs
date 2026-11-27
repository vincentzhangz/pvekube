//! MetalLB and Istio addons. Installers land after the cluster is reachable;
//! this crate currently exposes the pinned versions used by validation.

pub use pvekube_core::catalog::{DEFAULT_ISTIO_VERSION, DEFAULT_METALLB_VERSION};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddonVersions {
    pub metallb: &'static str,
    pub istio: &'static str,
}

pub const fn defaults() -> AddonVersions {
    AddonVersions {
        metallb: DEFAULT_METALLB_VERSION,
        istio: DEFAULT_ISTIO_VERSION,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_pinned() {
        let versions = defaults();
        assert!(versions.metallb.starts_with('v'));
        assert!(!versions.istio.starts_with('v'));
    }
}
