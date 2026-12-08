pub mod builder;
pub mod desktop;
pub mod normalize;
pub mod scripts;

pub use builder::{DebBuilder, verify_deb};
pub use desktop::{
    CopyrightSpec, DesktopEntrySpec, copyright_deb_entry, desktop_deb_entry, hicolor_icon_entries,
    hicolor_icon_entries_from_pngs, render_copyright, render_desktop_entry,
};
pub use normalize::{
    debian_arch_from_binary, normalize_architecture, normalize_package_name, normalize_version,
    parse_control, serialize_control, validate_architecture, validate_package_name,
    validate_version,
};
pub use scripts::{
    ScriptHookOptions, build_maintainer_scripts, default_lintian_overrides,
    lintian_override_deb_entry, validate_maintainer_script,
};

pub use crate::model::{
    CompressionKind, DebArtifact, DebBuildSummary, DebControl, DebFileEntry, DebFileSource,
    DebVerifyReport, MaintainerScripts,
};
