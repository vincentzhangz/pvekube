//! Embedded catalogs: supported OS images and the k3s/Istio/MetalLB
//! compatibility matrix. These are compiled into the binary so `validate`
//! never needs network access.
//!
//! The catalog is data, not code: image URLs and checksums are pinned
//! against the vendors' published checksum files and refreshed by the
//! weekly `update-catalog` job.

use semver::Version;

use crate::config::{Arch, Distro};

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

pub const OS_CATALOG: &[OsImage] = &[
    OsImage {
        distro: Distro::Debian,
        version: "11",
        status: SupportStatus::Eol,
        amd64: None,
        arm64: None,
    },
    OsImage {
        distro: Distro::Debian,
        version: "12",
        status: SupportStatus::Supported,
        amd64: Some(CloudImage {
            url: "https://cloud.debian.org/images/cloud/bookworm/latest/debian-12-generic-amd64.qcow2",
            algorithm: ChecksumAlgorithm::Sha512,
            checksum: "d597a8b422a0fa7f7cf1a0477d23be7f7514f32e57ccb8d0c69156e1be4a7e1712fb64aee6298520d70aa573b801d0cfe3392ab5de39829728760c0cf99ef4ec",
        }),
        arm64: Some(CloudImage {
            url: "https://cloud.debian.org/images/cloud/bookworm/latest/debian-12-generic-arm64.qcow2",
            algorithm: ChecksumAlgorithm::Sha512,
            checksum: "1e8651e41b5cd07cd0f9ee63aa72dffe28afe8f2f197f0b340576f43df8f10c4bf8352d3f8630e9a99b225802f2c2fdb25ac17e7182310a4a181fa4a7880c889",
        }),
    },
    OsImage {
        distro: Distro::Debian,
        version: "13",
        status: SupportStatus::Supported,
        amd64: Some(CloudImage {
            url: "https://cloud.debian.org/images/cloud/trixie/latest/debian-13-generic-amd64.qcow2",
            algorithm: ChecksumAlgorithm::Sha512,
            checksum: "562a4614952657a6ab8a89cda56eaf1bc85c8dfea51155184267bb6b6361eff215baf6afa2f8c2c8c2bad328ac6c30eead80664286ef4c8538368aeb7f87104f",
        }),
        arm64: Some(CloudImage {
            url: "https://cloud.debian.org/images/cloud/trixie/latest/debian-13-generic-arm64.qcow2",
            algorithm: ChecksumAlgorithm::Sha512,
            checksum: "bf83391b5a7b0c6bb33312befe7b092286b719544dd25d62f4acda627841ad192ab252c32d4e756419c276f8ec6e72dae53c917234475bcc687fc7d6fa919e99",
        }),
    },
    OsImage {
        distro: Distro::Ubuntu,
        version: "20.04",
        status: SupportStatus::Eol,
        amd64: None,
        arm64: None,
    },
    OsImage {
        distro: Distro::Ubuntu,
        version: "22.04",
        status: SupportStatus::Supported,
        amd64: Some(CloudImage {
            url: "https://cloud-images.ubuntu.com/releases/22.04/release/ubuntu-22.04-server-cloudimg-amd64.img",
            algorithm: ChecksumAlgorithm::Sha256,
            checksum: "77d19e53656f87c95f1f6c6be59c789083b3f77fa08f9d88011ee04085c61f87",
        }),
        arm64: Some(CloudImage {
            url: "https://cloud-images.ubuntu.com/releases/22.04/release/ubuntu-22.04-server-cloudimg-arm64.img",
            algorithm: ChecksumAlgorithm::Sha256,
            checksum: "e429865ad84a083a84fdbd51bf6fd6e4174bbb1610ba0d72ca01014c656d45bc",
        }),
    },
    OsImage {
        distro: Distro::Ubuntu,
        version: "24.04",
        status: SupportStatus::Supported,
        amd64: Some(CloudImage {
            url: "https://cloud-images.ubuntu.com/releases/24.04/release/ubuntu-24.04-server-cloudimg-amd64.img",
            algorithm: ChecksumAlgorithm::Sha256,
            checksum: "04e8f2461a16a44e78a370284471f29616cdd9baf1893df25807b71f985b6c94",
        }),
        arm64: Some(CloudImage {
            url: "https://cloud-images.ubuntu.com/releases/24.04/release/ubuntu-24.04-server-cloudimg-arm64.img",
            algorithm: ChecksumAlgorithm::Sha256,
            checksum: "50e24e1fb79e89116e939d90aa7738f7af48c442fa1bc2510131e0b39c50348e",
        }),
    },
    // RHEL-family entries are accepted by config but experimental: the
    // catalog-driven prep step (SELinux, dnf, firewalld) is not exercised
    // by tests yet, and validate warns until it is.
    OsImage {
        distro: Distro::Rocky,
        version: "9",
        status: SupportStatus::Experimental,
        amd64: None,
        arm64: None,
    },
    OsImage {
        distro: Distro::AlmaLinux,
        version: "9",
        status: SupportStatus::Experimental,
        amd64: None,
        arm64: None,
    },
];

pub fn os_image(distro: &Distro, version: &str) -> Option<&'static OsImage> {
    OS_CATALOG
        .iter()
        .find(|image| image.distro == *distro && image.version == version)
}

/// Pinned cloud image for a distro/version/arch combination.
pub fn cloud_image(
    distro: &Distro,
    version: &str,
    arch: &Arch,
) -> Option<&'static CloudImage> {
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
            for (arch, pinned) in
                [(Arch::Amd64, image.amd64), (Arch::Arm64, image.arm64)]
            {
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
                    pinned
                        .checksum
                        .chars()
                        .all(|c| c.is_ascii_hexdigit()),
                    "checksum must be lowercase-or-any hex: {}",
                    pinned.checksum
                );
                let looked_up = cloud_image(&image.distro, image.version, &arch);
                assert_eq!(looked_up, Some(&pinned));
            }
        }
    }
}
