#![forbid(unsafe_code)]

mod cli;
mod commands;
mod output;

use clap::Parser;
use cli::{Cli, Commands};
use commands::{cmd_convert, cmd_extract, cmd_inspect, cmd_probe};

fn main() -> miette::Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Probe { json } => cmd_probe(json),
        Commands::Inspect {
            input,
            json,
            no_host,
        } => cmd_inspect(&input, json, no_host),
        Commands::Convert(args) => cmd_convert(&args),
        Commands::Extract { input, output } => cmd_extract(&input, &output),
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser as _;

    use crate::cli::{Cli, Commands};
    use crate::commands::{build_convert_options, conversion_is_blocked, select_candidate};
    use fwbridge_core::model::{CompatibilityReport, VersionRelation};
    use uuid::Uuid;

    fn report(version_relation: VersionRelation) -> CompatibilityReport {
        CompatibilityReport {
            matched_device: None,
            guid_matched: false,
            version_relation,
            capsule_on_disk_ready: false,
            blocking_errors: vec!["blocked".to_owned()],
            warnings: Vec::new(),
        }
    }

    #[test]
    fn force_cannot_bypass_anti_rollback() {
        assert!(conversion_is_blocked(
            &report(VersionRelation::BelowMinimum),
            true
        ));
    }

    #[test]
    fn force_can_bypass_other_compatibility_errors() {
        assert!(!conversion_is_blocked(
            &report(VersionRelation::Unknown),
            true
        ));
        assert!(conversion_is_blocked(
            &report(VersionRelation::Unknown),
            false
        ));
    }

    #[test]
    fn clap_rejects_unknown_version_format() {
        let parsed = Cli::try_parse_from([
            "fwbridge",
            "convert",
            "firmware.exe",
            "-o",
            "update.cab",
            "--version-format",
            "typo",
        ]);
        assert!(parsed.is_err());
    }

    #[test]
    fn candidate_selection_rejects_ambiguous_default() {
        let first = sample_artifact();
        let second = fwbridge_core::model::FirmwareArtifact {
            path: "second.fd".to_owned(),
            ..sample_artifact()
        };
        assert!(select_candidate(&[first, second], None, None).is_err());
    }

    fn version_override(format: &str, version: &str) -> miette::Result<String> {
        let Commands::Convert(args) = Cli::parse_from([
            "fwbridge",
            "convert",
            "firmware.exe",
            "-o",
            "update.cab",
            "--fw-version",
            version,
            "--version-format",
            format,
        ])
        .command
        else {
            miette::bail!("expected convert command");
        };
        Ok(
            build_convert_options(&args, &sample_artifact(), Uuid::nil(), None, None)?
                .version_string,
        )
    }

    #[test]
    fn preserves_valid_version_overrides() -> miette::Result<()> {
        for (format, version) in [
            ("number", "1931694135.0"),
            ("quad", "115.35.80.55"),
            ("triplet", "115.35.20535"),
            ("pair", "29475.20535"),
            ("hex", "0x73235037"),
        ] {
            assert_eq!(version_override(format, version)?, version);
        }
        Ok(())
    }

    #[test]
    fn rejects_malformed_version_overrides() {
        for (format, version) in [
            ("number", "RGCN37WW"),
            ("quad", "1.2.3"),
            ("triplet", "1..3"),
            ("pair", "1.2.3"),
            ("hex", "0x"),
            ("hex", "0xG"),
        ] {
            assert!(
                version_override(format, version).is_err(),
                "{format} {version}"
            );
        }
    }

    fn sample_artifact() -> fwbridge_core::model::FirmwareArtifact {
        fwbridge_core::model::FirmwareArtifact {
            path: "sample.fd".to_owned(),
            kind: fwbridge_core::model::FirmwareKind::RawRom,
            size: 1,
            sha256: "00".repeat(32),
            esrt_guid: None,
            authenticode_digest: None,
            esrt_version: None,
            version_label: None,
            model_label: None,
            release_date: None,
            insyde: None,
            capsule: None,
            ami_fid: None,
            pe_certs: Vec::new(),
        }
    }
}
