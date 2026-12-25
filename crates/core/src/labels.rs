//! The labels of the format, which keep one use of a hash, a key, a signature
//! or a sealed value apart from every other. All that core uses are here, and none
//! may begin another: what follows a label could else be read as the rest of
//! the longer one.

macro_rules! labels {
    ($($(#[$doc:meta])* $name:ident = $label:literal;)*) => {
        $($(#[$doc])* pub(crate) const $name: &str = $label;)*

        #[cfg(test)]
        const ALL: &[&str] = &[$($name),*];
    };
}

labels! {
    LABEL_NAME_KEY = "clatra/v1/entry-name";
    LABEL_ROOT_CHECK = "clatra/v1/root-check";
    /// Also what the older roots are bound to, see [`crate::people`].
    LABEL_OLDER_ROOTS = "clatra/v1/older-roots";
    LABEL_FILE_WRAP = "clatra/v1/file-wrap";
    LABEL_FILE_KEY = "clatra/v1/file-key";
    LABEL_FILE_META = "clatra/v1/file-meta";
    LABEL_SIGN_FILE = "clatra/v1/sign-file";
    LABEL_SIGN_CONFIG = "clatra/v1/sign-config";
    LABEL_SIGN_WAYS = "clatra/v1/sign-ways";
    LABEL_SIGN_REQUEST = "clatra/v1/sign-request";
    LABEL_MEMBER = "clatra/v1/member";
    LABEL_ROOT = "clatra/v1/slot-root";
    LABEL_PASSWORD = "clatra/v1/slot-password";
    LABEL_RECOVERY = "clatra/v1/slot-recovery";
    LABEL_KEY_FILE = "clatra/v1/slot-keyfile";
    LABEL_FINGERPRINT = "clatra/v1/fingerprint";
    LABEL_WORDS = "clatra/v1/print-words";
}

#[cfg(test)]
mod tests {
    use super::ALL;

    /// Which also says that no two are the same.
    #[test]
    fn no_label_begins_another() {
        for (i, label) in ALL.iter().enumerate() {
            for (j, other) in ALL.iter().enumerate() {
                assert!(
                    i == j || !other.starts_with(label),
                    "{label} begins {other}"
                );
            }
        }
    }
}
