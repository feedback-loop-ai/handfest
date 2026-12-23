//! A witness that records every call and fails or answers as a test tells it to.

use std::cell::RefCell;
use std::rc::Rc;

use handfest_core::base64::encode_standard;
use handfest_ledger::{CheckpointWitness, LedgerCheckpoint, WitnessError, WitnessProof};

#[derive(Clone)]
pub(crate) struct RecordingWitness {
    kind: String,
    anchored: Rc<RefCell<Vec<LedgerCheckpoint>>>,
    verified: Rc<RefCell<Vec<LedgerCheckpoint>>>,
    fail_anchor: Rc<RefCell<Option<WitnessError>>>,
    fail_verify: Rc<RefCell<Option<WitnessError>>>,
    override_proof: Rc<RefCell<Option<WitnessProof>>>,
}

impl RecordingWitness {
    pub(crate) fn new(kind: &str) -> Self {
        Self {
            kind: kind.to_string(),
            anchored: Rc::new(RefCell::new(Vec::new())),
            verified: Rc::new(RefCell::new(Vec::new())),
            fail_anchor: Rc::new(RefCell::new(None)),
            fail_verify: Rc::new(RefCell::new(None)),
            override_proof: Rc::new(RefCell::new(None)),
        }
    }

    pub(crate) fn anchor_count(&self) -> usize {
        self.anchored.borrow().len()
    }

    pub(crate) fn anchored_checkpoints(&self) -> Vec<LedgerCheckpoint> {
        self.anchored.borrow().clone()
    }

    pub(crate) fn verified_count(&self) -> usize {
        self.verified.borrow().len()
    }

    pub(crate) fn set_fail_anchor(&self, err: Option<WitnessError>) {
        *self.fail_anchor.borrow_mut() = err;
    }

    pub(crate) fn set_fail_verify(&self, err: Option<WitnessError>) {
        *self.fail_verify.borrow_mut() = err;
    }

    pub(crate) fn set_override_proof(&self, proof: Option<WitnessProof>) {
        *self.override_proof.borrow_mut() = proof;
    }
}

impl CheckpointWitness for RecordingWitness {
    fn witness_kind(&self) -> &str {
        &self.kind
    }

    fn anchor(&self, cp: &LedgerCheckpoint) -> Result<WitnessProof, WitnessError> {
        self.anchored.borrow_mut().push(cp.clone());
        if let Some(err) = self.fail_anchor.borrow().clone() {
            return Err(err);
        }
        if let Some(proof) = self.override_proof.borrow().clone() {
            return Ok(proof);
        }
        let mut proof_bytes = b"mock-proof:".to_vec();
        proof_bytes.extend_from_slice(&cp.checkpoint_digest());
        Ok(WitnessProof {
            witness_kind: self.kind.clone(),
            checkpoint_digest_hex: cp.checkpoint_digest_hex(),
            proof_bytes_b64: encode_standard(&proof_bytes),
            anchored_at: cp.timestamp,
        })
    }

    fn verify(&self, cp: &LedgerCheckpoint, proof: &WitnessProof) -> Result<(), WitnessError> {
        self.verified.borrow_mut().push(cp.clone());
        if let Some(err) = self.fail_verify.borrow().clone() {
            return Err(err);
        }
        let mut expected = b"mock-proof:".to_vec();
        expected.extend_from_slice(&cp.checkpoint_digest());
        if proof.proof_bytes_b64 != encode_standard(&expected) {
            return Err(WitnessError::VerificationFailed(
                "mock proof bytes do not match checkpoint digest".to_string(),
            ));
        }
        Ok(())
    }
}
