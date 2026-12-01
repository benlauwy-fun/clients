// MVP, delete with PM-41067

use anyhow::{anyhow, Result};

use crate::VerifiableAppData;

#[cfg(target_os = "windows")]
mod modifier_keys;

#[cfg(target_os = "windows")]
pub(crate) use modifier_keys::*;

#[cfg_attr(target_os = "linux", path = "linux.rs")]
#[cfg_attr(target_os = "macos", path = "macos.rs")]
#[cfg_attr(target_os = "windows", path = "windows/mod.rs")]
mod windowing;

/// Resolves the application that owns the foreground window from its process and executable.
///
/// Autotype matches vault items against this data, never against the window title, which any
/// web page or document name can set.
///
/// # Errors
///
/// Returns an error if the foreground window can't be resolved to a pairable application, or on
/// platforms where autotype is not supported.
pub fn get_active_app() -> Result<VerifiableAppData> {
    #[cfg(target_os = "windows")]
    {
        crate::get_active_app()
    }

    #[cfg(not(target_os = "windows"))]
    {
        Err(anyhow!("Autotype is not supported on this platform"))
    }
}

/// Types the input text wherever the user's cursor is, but only if the foreground application is
/// still `expected`.
///
/// # Arguments
///
/// * `expected` the application the vault item was matched against.
/// * `input` an array of utf-16 encoded characters to insert.
/// * `keyboard_shortcut` a vector of valid shortcut keys: Control, Alt, Super, Shift, letters a - Z
///
/// # Errors
///
/// This function returns an `anyhow::Error` if the foreground application changed since the
/// match, or if there is any issue in typing the input. Detailed reasons will vary based on
/// platform implementation.
pub fn type_input(
    expected: &VerifiableAppData,
    input: &[u16],
    keyboard_shortcut: &[String],
) -> Result<()> {
    let current = get_active_app()?;

    if current != *expected {
        tracing::error!(
            %expected,
            %current,
            "active application changed since matching; cancelling."
        );
        return Err(anyhow!(
            "active application changed since matching; cancelling."
        ));
    }

    windowing::type_input(input, keyboard_shortcut)
}
