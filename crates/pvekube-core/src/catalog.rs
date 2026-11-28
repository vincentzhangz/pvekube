//! Embedded catalogs: supported OS images and the k3s/Istio/MetalLB
//! compatibility matrix. These are compiled into the binary so `validate`
//! never needs network access.
//!
//! The catalog is data, not code: image URLs and checksums are pinned
//! against the vendors' published checksum files and refreshed by the
//! weekly `update-catalog` job.

use semver::Version;

use crate::config::{Arch, Distro};

// `OS_CATALOG` and the `DEFAULT_*` pins are generated at build time from
// `assets/catalog/*.yaml` (see `build.rs`); the runtime types below stay
// hand-written.
include!(concat!(env!("OUT_DIR"), "/catalog_gen.rs"));

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SupportStatus {
    Supported,
    Experimental,
    Eol,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChecksumAlgorithm {
    Sha256,
    Sha512,
}

impl ChecksumAlgorithm {
    /// Name accepted by the Proxmox `download-url` API and common
    /// checksum-file conventions.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Sha512 => "sha512",
        }
    }

    pub fn hex_length(&self) -> usize {
        match self {
            Self::Sha256 => 64,
            Self::Sha512 => 128,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CloudImage {
    pub url: &'static str,
    pub algorithm: ChecksumAlgorithm,
    pub checksum: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OsImage {
    pub distro: Distro,
    pub version: &'static str,
    pub status: SupportStatus,
    pub amd64: Option<CloudImage>,
    pub arm64: Option<CloudImage>,
}

pub fn os_image(distro: &Distro, version: &str) -> Option<&'static OsImage> {
    OS_CATALOG
        .iter()
        .find(|image| image.distro == *distro && image.version == version)
}

/// Pinned cloud image for a distro/version/arch combination.
pub fn cloud_image(distro: &Distro, version: &str, arch: &Arch) -> Option<&'static CloudImage> {
    let image = os_image(distro, version)?;
    match arch {
        Arch::Amd64 => image.amd64.as_ref(),
        Arch::Arm64 => image.arm64.as_ref(),
    }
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

    #[test]
    fn supported_entries_have_pinned_images() {
        for image in OS_CATALOG {
            if image.status != SupportStatus::Supported {
                continue;
            }
            for (arch, pinned) in [(Arch::Amd64, image.amd64), (Arch::Arm64, image.arm64)] {
                let pinned = pinned.unwrap_or_else(|| {
                    panic!(
                        "supported entry {} {} must pin an {} image",
                        image.distro.as_str(),
                        image.version,
                        arch.as_str()
                    )
                });
                assert!(pinned.url.starts_with("https://"), "{}", pinned.url);
                assert_eq!(pinned.checksum.len(), pinned.algorithm.hex_length());
                assert!(
                    pinned.checksum.chars().all(|c| c.is_ascii_hexdigit()),
                    "checksum must be lowercase-or-any hex: {}",
                    pinned.checksum
                );
                let looked_up = cloud_image(&image.distro, image.version, &arch);
                assert_eq!(looked_up, Some(&pinned));
            }
        }
    }
}
