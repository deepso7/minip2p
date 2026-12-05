use core::fmt;

/// A transport limit that cannot work: a zero where a size is needed, or
/// limits that contradict each other.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidLimit {
    /// The offending field.
    pub field: &'static str,
    /// What it must satisfy.
    pub requirement: &'static str,
}

impl fmt::Display for InvalidLimit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid limit `{}`: {}", self.field, self.requirement)
    }
}

impl core::error::Error for InvalidLimit {}

impl From<minip2p_core::PqPolicyError> for InvalidLimit {
    /// Names the post-quantum policy field a transport constructor rejects:
    /// `pq_kex` when strict key exchange cannot be enforced, `pq_auth` when
    /// strict authentication cannot.
    fn from(error: minip2p_core::PqPolicyError) -> Self {
        use minip2p_core::PqPolicyError;
        match error {
            PqPolicyError::AuthRequiresPqKex => Self {
                field: "pq_auth",
                requirement: "PqAuthPolicy::Require needs PqKexPolicy::Require",
            },
            PqPolicyError::NotCompiledIn => Self {
                field: "pq_kex",
                requirement: "PqKexPolicy::Require needs the transport's `pq` feature",
            },
            PqPolicyError::ClassicalLocalIdentity => Self {
                field: "pq_auth",
                requirement: "PqAuthPolicy::Require needs a post-quantum local identity",
            },
            _ => Self {
                field: "pq_kex",
                requirement: "the post-quantum policy cannot be enforced",
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use minip2p_core::PqPolicyError;

    #[test]
    fn pq_policy_errors_name_the_offending_field() {
        assert_eq!(
            InvalidLimit::from(PqPolicyError::AuthRequiresPqKex).field,
            "pq_auth"
        );
        assert_eq!(
            InvalidLimit::from(PqPolicyError::NotCompiledIn).field,
            "pq_kex"
        );
        assert_eq!(
            InvalidLimit::from(PqPolicyError::ClassicalLocalIdentity).field,
            "pq_auth"
        );
    }
}
