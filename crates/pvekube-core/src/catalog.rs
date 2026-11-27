//! Embedded catalogs: supported OS images and the k3s/Istio/MetalLB
//! compatibility matrix. These are compiled into the binary so `validate`
//! never needs network access.

use semver::Version;

use crate::config::Distro;

pub const DEFAULT_K3S_VERSION: &str = "v1.37.2+k3s1";
pub const DEFAULT_METALLB_VERSION: &str = "v0.16.2";
pub const DEFAULT_ISTIO_VERSION: &str = "1.32.0";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SupportStatus {
    Supported,
    Experimental,
    Eol,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CloudImage {
    pub url: &'static str,
    pub sha256: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OsImage {
    pub distro: Distro,
    pub version: &'static str,
    pub status: SupportStatus,
    /// Filled in when the image manifest is pinned; `validate` does not need it.
    pub cloud_image: Option<CloudImage>,
}

pub const OS_CATALOG: &[OsImage] = &[
    OsImage {
        distro: Distro::Debian,
        version: "11",
        status: SupportStatus::Eol,
        cloud_image: None,
    },
    OsImage {
        distro: Distro::Debian,
        version: "12",
        status: SupportStatus::Supported,
        cloud_image: None,
    },
    OsImage {
        distro: Distro::Debian,
        version: "13",
        status: SupportStatus::Supported,
        cloud_image: None,
    },
    OsImage {
        distro: Distro::Ubuntu,
        version: "20.04",
        status: SupportStatus::Eol,
        cloud_image: None,
    },
    OsImage {
        distro: Distro::Ubuntu,
        version: "22.04",
        status: SupportStatus::Supported,
        cloud_image: None,
    },
    OsImage {
        distro: Distro::Ubuntu,
        version: "24.04",
        status: SupportStatus::Supported,
        cloud_image: None,
    },
    OsImage {
        distro: Distro::Rocky,
        version: "9",
        status: SupportStatus::Supported,
        cloud_image: None,
    },
    OsImage {
        distro: Distro::AlmaLinux,
        version: "9",
        status: SupportStatus::Supported,
        cloud_image: None,
    },
];

pub fn os_image(distro: &Distro, version: &str) -> Option<&'static OsImage> {
    OS_CATALOG
        .iter()
        .find(|image| image.distro == *distro && image.version == version)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MatrixRow {
    /// `(major, minor)` of the k3s release, e.g. `(1, 37)`.
    pub k3s_minor: (u64, u64),
    pub istio: &'static [&'static str],
    pub metallb: &'static [&'static str],
}

/// Istio 1.32 supports Kubernetes 1.33 through 1.37; k3s tracks upstream
/// Kubernetes minors. MetalLB 0.16 is the pinned v1 release.
pub const COMPATIBILITY: &[MatrixRow] = &[
    MatrixRow {
        k3s_minor: (1, 33),
        istio: &["1.32"],
        metallb: &["0.16"],
    },
    MatrixRow {
        k3s_minor: (1, 34),
        istio: &["1.32"],
        metallb: &["0.16"],
    },
    MatrixRow {
        k3s_minor: (1, 35),
        istio: &["1.32"],
        metallb: &["0.16"],
    },
    MatrixRow {
        k3s_minor: (1, 36),
        istio: &["1.32"],
        metallb: &["0.16"],
    },
    MatrixRow {
        k3s_minor: (1, 37),
        istio: &["1.32"],
        metallb: &["0.16"],
    },
];

pub fn compatibility_row(k3s: &Version) -> Option<&'static MatrixRow> {
    COMPATIBILITY
        .iter()
        .find(|row| row.k3s_minor == (k3s.major, k3s.minor))
}

pub fn istio_supported(k3s: &Version, istio: &Version) -> bool {
    let Some(row) = compatibility_row(k3s) else {
        return false;
    };
    let minor = format!("{}.{}", istio.major, istio.minor);
    row.istio.contains(&minor.as_str())
}

pub fn metallb_supported(k3s: &Version, metallb: &Version) -> bool {
    let Some(row) = compatibility_row(k3s) else {
        return false;
    };
    let minor = format!("{}.{}", metallb.major, metallb.minor);
    row.metallb.contains(&minor.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> Version {
        Version::parse(s.trim_start_matches('v')).expect("valid version")
    }

    #[test]
    fn defaults_are_supported() {
        let k3s = v(DEFAULT_K3S_VERSION);
        assert!(istio_supported(&k3s, &v(DEFAULT_ISTIO_VERSION)));
        assert!(metallb_supported(&k3s, &v(DEFAULT_METALLB_VERSION)));
    }

    #[test]
    fn unknown_k3s_minor_is_unsupported() {
        let k3s = v("v1.99.0+k3s1");
        assert!(!istio_supported(&k3s, &v("1.32.0")));
        assert!(!metallb_supported(&k3s, &v("0.16.2")));
    }

    #[test]
    fn catalog_versions_are_unique() {
        for (i, a) in OS_CATALOG.iter().enumerate() {
            for b in &OS_CATALOG[i + 1..] {
                assert!(
                    !(a.distro == b.distro && a.version == b.version),
                    "duplicate catalog entry for {} {}",
                    a.distro.as_str(),
                    a.version
                );
            }
        }
    }
}
