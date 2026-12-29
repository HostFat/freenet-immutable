//! Content-addressed immutable web container contract for Freenet.
//!
//! - `parameters`: at least 32 bytes. `parameters[0..32]` MUST equal `BLAKE3(state)`.
//!   Additional trailing bytes (e.g., a vanity nonce) are permitted and ignored.
//! - `state`: Freenet WebApp framing:
//!   `[metadata_len: u64 BE][metadata_bytes][web_len: u64 BE][webapp_tar_xz]`
//!   with zero trailing bytes and total size <= 50 MiB.
//! - Immutability: because `parameters[0..32]` commits to the exact byte hash of
//!   `state`, there is no signing key and only ONE valid non-empty state can ever
//!   exist for a given `ContractInstanceId` — even after full network eviction.
//! - Merge laws: forms the 2-element join-semilattice `{ empty, S }` which is
//!   strictly associative, commutative, and idempotent, with a 1-byte summary
//!   (`0x00` / `0x01`) and 0-byte delta when the peer is already up to date.

use freenet_stdlib::prelude::*;

const MAX_METADATA_SIZE: usize = 1024;
/// Freenet node hard state ceiling (50 MiB).
const MAX_STATE_SIZE: usize = 50 * 1024 * 1024;

const SUMMARY_EMPTY: u8 = 0;
const SUMMARY_PRESENT: u8 = 1;

pub struct ImmutableWebContainer;

fn is_valid_framing(state: &[u8]) -> bool {
    if state.is_empty() || state.len() > MAX_STATE_SIZE {
        return false;
    }
    if state.len() < 16 {
        return false;
    }

    let meta_len_u64 = u64::from_be_bytes([
        state[0], state[1], state[2], state[3], state[4], state[5], state[6], state[7],
    ]);
    let Ok(meta_len) = usize::try_from(meta_len_u64) else {
        return false;
    };
    if meta_len > MAX_METADATA_SIZE {
        return false;
    }

    let Some(web_len_offset) = 8usize.checked_add(meta_len) else {
        return false;
    };
    let Some(web_data_offset) = web_len_offset.checked_add(8) else {
        return false;
    };
    if web_data_offset > state.len() {
        return false;
    }

    let web_len_u64 = u64::from_be_bytes([
        state[web_len_offset],
        state[web_len_offset + 1],
        state[web_len_offset + 2],
        state[web_len_offset + 3],
        state[web_len_offset + 4],
        state[web_len_offset + 5],
        state[web_len_offset + 6],
        state[web_len_offset + 7],
    ]);
    let Ok(web_len) = usize::try_from(web_len_u64) else {
        return false;
    };
    if web_len == 0 {
        return false;
    }

    let Some(expected_total) = web_data_offset.checked_add(web_len) else {
        return false;
    };
    expected_total == state.len()
}

fn is_valid_state(params: &[u8], state: &[u8]) -> bool {
    if params.len() < 32 {
        return false;
    }
    if !is_valid_framing(state) {
        return false;
    }
    blake3::hash(state).as_bytes() == &params[..32]
}

#[contract]
impl ContractInterface for ImmutableWebContainer {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        if is_valid_state(parameters.as_ref(), state.as_ref()) {
            Ok(ValidateResult::Valid)
        } else {
            Ok(ValidateResult::Invalid)
        }
    }

    fn update_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        data: Vec<UpdateData<'static>>,
    ) -> Result<UpdateModification<'static>, ContractError> {
        let params = parameters.as_ref();
        if params.len() < 32 {
            return Err(ContractError::InvalidUpdateWithInfo {
                reason: "Parameters must be at least 32 bytes (BLAKE3 state hash)".to_string(),
            });
        }

        let current_valid = if state.as_ref().is_empty() {
            false
        } else if is_valid_state(params, state.as_ref()) {
            true
        } else {
            return Err(ContractError::InvalidState);
        };

        let mut candidate: Option<State<'static>> = None;

        for update in data {
            match update {
                UpdateData::State(incoming) => {
                    if incoming.as_ref().is_empty() {
                        continue;
                    }
                    if !is_valid_state(params, incoming.as_ref()) {
                        return Err(ContractError::InvalidUpdateWithInfo {
                            reason: "Incoming state does not match content-addressed BLAKE3 hash"
                                .to_string(),
                        });
                    }
                    if candidate.is_none() {
                        candidate = Some(incoming);
                    }
                }
                UpdateData::Delta(delta) => {
                    if delta.as_ref().is_empty() {
                        continue;
                    }
                    if !is_valid_state(params, delta.as_ref()) {
                        return Err(ContractError::InvalidUpdateWithInfo {
                            reason: "Incoming delta does not match content-addressed BLAKE3 hash"
                                .to_string(),
                        });
                    }
                    if candidate.is_none() {
                        candidate = Some(State::from(delta.into_owned().into_bytes()));
                    }
                }
                UpdateData::StateAndDelta {
                    state: inc_state,
                    delta: inc_delta,
                } => {
                    if !inc_state.as_ref().is_empty() {
                        if !is_valid_state(params, inc_state.as_ref()) {
                            return Err(ContractError::InvalidUpdateWithInfo {
                                reason: "Incoming state does not match content-addressed BLAKE3 hash"
                                    .to_string(),
                            });
                        }
                        if candidate.is_none() {
                            candidate = Some(inc_state);
                        }
                    }
                    if !inc_delta.as_ref().is_empty() {
                        if !is_valid_state(params, inc_delta.as_ref()) {
                            return Err(ContractError::InvalidUpdateWithInfo {
                                reason: "Incoming delta does not match content-addressed BLAKE3 hash"
                                    .to_string(),
                            });
                        }
                        if candidate.is_none() {
                            candidate = Some(State::from(inc_delta.into_owned().into_bytes()));
                        }
                    }
                }
                _ => {}
            }
        }

        if current_valid {
            // Idempotent: any valid incoming state/delta has identical bytes to `state`.
            Ok(UpdateModification::valid(state))
        } else if let Some(new_state) = candidate {
            Ok(UpdateModification::valid(new_state))
        } else {
            Ok(UpdateModification::valid(state))
        }
    }

    fn summarize_state(
        parameters: Parameters<'static>,
        state: State<'static>,
    ) -> Result<StateSummary<'static>, ContractError> {
        if state.as_ref().is_empty() {
            return Ok(StateSummary::from(vec![SUMMARY_EMPTY]));
        }
        if !is_valid_state(parameters.as_ref(), state.as_ref()) {
            return Err(ContractError::InvalidState);
        }
        Ok(StateSummary::from(vec![SUMMARY_PRESENT]))
    }

    fn get_state_delta(
        parameters: Parameters<'static>,
        state: State<'static>,
        summary: StateSummary<'static>,
    ) -> Result<StateDelta<'static>, ContractError> {
        if state.as_ref().is_empty() {
            return Ok(StateDelta::from(Vec::new()));
        }
        if !is_valid_state(parameters.as_ref(), state.as_ref()) {
            return Err(ContractError::InvalidState);
        }
        if summary.as_ref() == [SUMMARY_PRESENT] {
            Ok(StateDelta::from(Vec::new()))
        } else {
            Ok(StateDelta::from(state.as_ref().to_vec()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_state(meta: &[u8], web: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let mut state = Vec::new();
        state.extend_from_slice(&(meta.len() as u64).to_be_bytes());
        state.extend_from_slice(meta);
        state.extend_from_slice(&(web.len() as u64).to_be_bytes());
        state.extend_from_slice(web);
        let params = blake3::hash(&state).as_bytes().to_vec();
        (params, state)
    }

    #[test]
    fn valid_state_and_vanity_nonce_pass() {
        let (mut params, state) = make_state(b"\xa2", b"fake-tar-xz-payload");
        assert!(matches!(
            ImmutableWebContainer::validate_state(
                Parameters::from(params.clone()),
                State::from(state.clone()),
                RelatedContracts::default(),
            ),
            Ok(ValidateResult::Valid)
        ));

        // Extra trailing nonce bytes in parameters are allowed
        params.extend_from_slice(&12345u64.to_le_bytes());
        assert!(matches!(
            ImmutableWebContainer::validate_state(
                Parameters::from(params),
                State::from(state),
                RelatedContracts::default(),
            ),
            Ok(ValidateResult::Valid)
        ));
    }

    #[test]
    fn tampered_or_trailing_bytes_rejected() {
        let (params, mut state) = make_state(b"{}", b"hello");

        let mut flipped = state.clone();
        *flipped.last_mut().unwrap() ^= 1;
        assert!(matches!(
            ImmutableWebContainer::validate_state(
                Parameters::from(params.clone()),
                State::from(flipped),
                RelatedContracts::default(),
            ),
            Ok(ValidateResult::Invalid)
        ));

        // Trailing byte after declared web_len must fail even if params hashes it
        state.push(0x99);
        let trailing_params = blake3::hash(&state).as_bytes().to_vec();
        assert!(matches!(
            ImmutableWebContainer::validate_state(
                Parameters::from(trailing_params),
                State::from(state),
                RelatedContracts::default(),
            ),
            Ok(ValidateResult::Invalid)
        ));
    }

    #[test]
    fn merge_idempotent_and_rejects_different_state() {
        let (params, state) = make_state(b"{}", b"immutable-content");

        // Hydrate from empty
        let hydrated = ImmutableWebContainer::update_state(
            Parameters::from(params.clone()),
            State::from(Vec::new()),
            vec![UpdateData::State(State::from(state.clone()))],
        )
        .unwrap()
        .unwrap_valid();
        assert_eq!(hydrated.as_ref(), state.as_slice());

        // Re-deliver same state -> idempotent
        let again = ImmutableWebContainer::update_state(
            Parameters::from(params.clone()),
            State::from(state.clone()),
            vec![UpdateData::State(State::from(state.clone()))],
        )
        .unwrap()
        .unwrap_valid();
        assert_eq!(again.as_ref(), state.as_slice());

        // Empty delta -> idempotent
        let empty_delta = ImmutableWebContainer::update_state(
            Parameters::from(params.clone()),
            State::from(state.clone()),
            vec![UpdateData::Delta(StateDelta::from(Vec::new()))],
        )
        .unwrap()
        .unwrap_valid();
        assert_eq!(empty_delta.as_ref(), state.as_slice());

        // Different state -> rejected!
        let (_, other_state) = make_state(b"{}", b"tampered-content");
        assert!(ImmutableWebContainer::update_state(
            Parameters::from(params),
            State::from(state),
            vec![UpdateData::State(State::from(other_state))],
        )
        .is_err());
    }

    #[test]
    fn summary_and_delta_roundtrip() {
        let (params, state) = make_state(b"{}", b"payload");

        let empty_summary = ImmutableWebContainer::summarize_state(
            Parameters::from(params.clone()),
            State::from(Vec::new()),
        )
        .unwrap();
        assert_eq!(empty_summary.as_ref(), &[SUMMARY_EMPTY]);

        let present_summary = ImmutableWebContainer::summarize_state(
            Parameters::from(params.clone()),
            State::from(state.clone()),
        )
        .unwrap();
        assert_eq!(present_summary.as_ref(), &[SUMMARY_PRESENT]);

        // Up-to-date peer receives 0-byte delta
        let delta_same = ImmutableWebContainer::get_state_delta(
            Parameters::from(params.clone()),
            State::from(state.clone()),
            present_summary,
        )
        .unwrap();
        assert!(delta_same.as_ref().is_empty());

        // Empty peer receives full state delta
        let delta_empty = ImmutableWebContainer::get_state_delta(
            Parameters::from(params),
            State::from(state.clone()),
            empty_summary,
        )
        .unwrap();
        assert_eq!(delta_empty.as_ref(), state.as_slice());
    }
}
