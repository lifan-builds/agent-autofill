// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.

//! The native executable can be installed without the Python CLI.
use serde_json::{Value, json};

const IDENTIFIER: &str = "com.lifanbuilds.agent-autofill-rs";

fn describe(display: &str, verify: impl FnOnce(&str) -> bool) -> Value {
    if display
        .lines()
        .any(|line| line == "Signature=adhoc" || line.contains("designated => cdhash "))
    {
        return json!({
            "state": "ad-hoc",
            "summary": "Ad-hoc signature (cdhash). Upgrades can prompt again. Run agent-autofill setup-signing."
        });
    }
    let requirement = display
        .lines()
        .find_map(|line| line.strip_prefix("designated => "));
    if let Some(dr) = requirement
        && display
            .lines()
            .any(|line| line == format!("Identifier={IDENTIFIER}"))
        && display
            .lines()
            .any(|line| line.starts_with("Signature size="))
        && let Some(pin) = dr
            .strip_prefix(&format!("identifier \"{IDENTIFIER}\" and certificate "))
            .and_then(|tail| {
                tail.strip_prefix("leaf = H\"")
                    .or_else(|| tail.strip_prefix("0 = H\""))
            })
            .and_then(|tail| tail.strip_suffix('"'))
        && pin.len() == 40
        && pin.bytes().all(|b| b.is_ascii_hexdigit())
        && verify(dr)
    {
        return json!({
            "state": "certificate",
            "certificate": pin.to_ascii_lowercase(),
            "summary": "App identifier and signing certificate are pinned. Reuse this identity for upgrades."
        });
    }
    json!({
        "state": "unverified",
        "summary": "App signing identity unverified. Run agent-autofill setup-signing."
    })
}

#[cfg(target_os = "macos")]
pub fn inspect(path: &std::path::Path) -> Value {
    use std::process::Command;
    let display = Command::new("/usr/bin/codesign")
        .args(["-d", "-r-", "--verbose=4"])
        .arg(path)
        .output()
        .ok()
        .filter(|out| out.status.success())
        .map(|out| {
            String::from_utf8_lossy(&out.stderr).into_owned()
                + &String::from_utf8_lossy(&out.stdout)
        })
        .unwrap_or_default();
    describe(&display, |dr| {
        Command::new("/usr/bin/codesign")
            .args(["--verify", "--strict", &format!("-R={dr}")])
            .arg(path)
            .output()
            .is_ok_and(|out| out.status.success())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_exact_verified_requirement_is_stable() {
        let pin = "1a".repeat(20);
        let good = format!(
            "Identifier={IDENTIFIER}\nSignature size=123\ndesignated => identifier \"{IDENTIFIER}\" and certificate leaf = H\"{pin}\""
        );
        assert_eq!(describe(&good, |_| true)["certificate"], pin);
        for bad in [
            good.replace(IDENTIFIER, "unrelated"),
            format!("{good} or true"),
            good.replace(&pin, "ab"),
            good.replace("Signature size=123", ""),
        ] {
            assert_eq!(describe(&bad, |_| true)["state"], "unverified");
        }
        assert_eq!(describe(&good, |_| false)["state"], "unverified");
        let adhoc = format!("Signature=adhoc\n# designated => cdhash H\"{pin}\"");
        let status = describe(&adhoc, |_| panic!("no certificate"));
        assert_eq!(status["state"], "ad-hoc");
        assert!(
            status["summary"]
                .as_str()
                .unwrap()
                .contains("setup-signing")
        );
    }
}
