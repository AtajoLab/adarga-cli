// SPDX-License-Identifier: Apache-2.0
//! Protected-path classification: files whose contents must never be
//! copied into the run journal or reports (password hashes, private keys,
//! sudoers).

/// Decide whether a path's content is protected. Metadata (mode, owner,
/// checksum) may still be recorded; contents never leave the file.
pub fn is_protected_path(path: &str) -> bool {
    let path = path.trim_start_matches("/");
    let segments: Vec<&str> = path.split('/').collect();
    // Anything under /etc/ssl/private.
    if segments.len() >= 3
        && segments[0] == "etc"
        && segments[1] == "ssl"
        && segments[2] == "private"
    {
        return true;
    }
    let file_name = segments.last().copied().unwrap_or("");
    match file_name {
        "shadow" | "gshadow" | "shadow-" | "gshadow-" => true,
        "sudoers" => true,
        _ => {
            // Private keys by extension.
            let lower = file_name.to_ascii_lowercase();
            lower.ends_with(".key")
                || lower.ends_with(".pem")
                || lower.ends_with(".p12")
                || lower.ends_with(".pfx")
        }
    }
}

/// Whether the path matches a protected file (including `-` backup twins
/// like /etc/shadow-).
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_protected_paths() {
        for path in [
            "/etc/shadow",
            "/etc/shadow-",
            "/etc/gshadow",
            "/etc/gshadow-",
            "/etc/sudoers",
            "/etc/ssl/private/server.key",
            "/etc/ssl/private/wildcard.example.pem",
            "/etc/ssl/private/cert.p12",
        ] {
            assert!(is_protected_path(path), "{path} must be protected");
        }
        for path in [
            "/etc/passwd",
            "/etc/group",
            "/etc/ssh/sshd_config",
            "/etc/issue",
            "/etc/apt/apt.conf.d/20auto-upgrades",
            "/etc/ssl/certs/server.crt",
        ] {
            assert!(!is_protected_path(path), "{path} is not protected");
        }
    }
}
