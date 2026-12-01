// MVP, delete with PM-41067
#[napi]
pub mod autotype_mvp {
    use std::path::PathBuf;

    use autotype::{AppData, AppMetadata, VerifiableAppData};

    /// The application that owns the foreground window, resolved from its process.
    #[napi(object)]
    pub struct ActiveApp {
        /// Human-readable name for the app (e.g. `Google Chrome`).
        pub display_name: String,
        /// File name of the app's executable (e.g. `chrome.exe`).
        pub executable_name: String,
        /// Normalized path to the app's executable.
        pub path: String,
        /// OS-dependent unique ID of the active window.
        pub id: u32,
        /// Process ID of the app.
        pub pid: u32,
    }

    impl From<VerifiableAppData> for ActiveApp {
        fn from(app: VerifiableAppData) -> Self {
            let path = app.app_data.path.to_string_lossy().into_owned();
            Self {
                display_name: app.app_data.display_name,
                executable_name: executable_name(&path).to_owned(),
                path,
                id: app.app_metadata.id,
                pid: app.app_metadata.pid,
            }
        }
    }

    impl From<ActiveApp> for VerifiableAppData {
        fn from(app: ActiveApp) -> Self {
            Self {
                app_data: AppData {
                    display_name: app.display_name,
                    path: PathBuf::from(app.path),
                },
                app_metadata: AppMetadata {
                    id: app.id,
                    pid: app.pid,
                },
            }
        }
    }

    fn executable_name(path: &str) -> &str {
        path.rsplit(['\\', '/']).next().unwrap_or(path)
    }

    #[napi]
    pub fn get_active_app() -> napi::Result<ActiveApp> {
        Ok(autotype::mvp::get_active_app()?.into())
    }

    #[napi]
    pub fn type_input(
        expected_app: ActiveApp,
        input: Vec<u16>,
        keyboard_shortcut: Vec<String>,
    ) -> napi::Result<(), napi::Status> {
        Ok(autotype::mvp::type_input(
            &expected_app.into(),
            &input,
            &keyboard_shortcut,
        )?)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn executable_name_takes_the_last_path_segment() {
            assert_eq!(
                executable_name("%ProgramFiles%\\Google\\Chrome\\chrome.exe"),
                "chrome.exe"
            );
            assert_eq!(executable_name("C:/Tools/vpn.exe"), "vpn.exe");
            assert_eq!(executable_name("notepad.exe"), "notepad.exe");
        }

        #[test]
        fn active_app_round_trips_to_verifiable_app_data() {
            let original = VerifiableAppData {
                app_data: AppData {
                    display_name: "Notepad".to_owned(),
                    path: PathBuf::from("%SystemRoot%\\notepad.exe"),
                },
                app_metadata: AppMetadata { id: 7, pid: 42 },
            };

            let active: ActiveApp = original.clone().into();
            assert_eq!(active.executable_name, "notepad.exe");
            assert_eq!(VerifiableAppData::from(active), original);
        }
    }
}
