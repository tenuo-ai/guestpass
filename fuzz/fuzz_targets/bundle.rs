//! The bundle the post job reads (spec §10.4), and `Bundle::verify`.
//!
//! Two inputs. Raw JSON, which must never panic the verifier. And a draft
//! that is reviewed and approved the way the daemon does it, then tampered
//! with one byte of its JSON. Invariants: an honest approval verifies, to
//! exactly the approved text (removed passages replaced); and a tampered
//! bundle that still verifies approves the same passages, decision, record
//! and checks. Only the layout between passages (`sep`, `prefix`) may
//! differ: the approval does not cover it (`review::Passage`).
#![no_main]

use arbitrary::{Arbitrary, Unstructured};
use guestpass_session::evidence::{self, Check};
use guestpass_session::messages::{B64, ItemRequest};
use guestpass_session::record::{Entry, Record, Start};
use guestpass_session::review::{
    Approved, Bundle, BundlePassage, Decision, REMOVED, Review, SaltedPassage, approval_message,
    check_for_review, checks_digest, root_binding_message, split_passages, without_hidden,
};
use libfuzzer_sys::fuzz_target;
use std::collections::BTreeSet;

/// The sharer's endpoint secret key.
const SHARER: [u8; 32] = [1; 32];

#[derive(Arbitrary, Debug)]
struct Approval {
    draft: String,
    removed: u64,
    decline: bool,
    salt: u8,
    reason: String,
    tamper_at: u32,
    tamper: Tamper,
}

#[derive(Arbitrary, Debug)]
enum Tamper {
    Set(u8),
    Insert(u8),
    Remove,
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let sharer = iroh::SecretKey::from_bytes(&SHARER);
    let endpoint = *sharer.public().as_bytes();
    if mode & 1 == 0 {
        if let Ok(bundle) = serde_json::from_slice::<Bundle>(rest) {
            let _ = bundle.verify(&endpoint);
        }
        return;
    }
    let Ok(input) = Approval::arbitrary_take_rest(Unstructured::new(rest)) else {
        return;
    };
    let draft = without_hidden(&input.draft);
    let salted: Vec<SaltedPassage> = split_passages(&draft)
        .into_iter()
        .zip(0u8..)
        .map(|(passage, i)| SaltedPassage {
            passage,
            salt: B64::encode(&[input.salt ^ i; 16]),
        })
        .collect();
    let Ok(commitment) = check_for_review(&salted) else {
        return;
    };
    let n = salted.len() as u32;
    let decision = match input.decline {
        true => Decision::Decline,
        false => Decision::Post,
    };
    let removed: BTreeSet<u32> = match decision {
        Decision::Decline => (1..=n).collect(),
        Decision::Post => (1..=n.min(64))
            .filter(|id| input.removed >> (id - 1) & 1 == 1)
            .collect(),
    };
    let passages: Vec<_> = salted.iter().map(|p| p.passage.clone()).collect();
    let checks: Vec<Check> = evidence::check(&passages, &[], &[])
        .into_iter()
        .filter(|c| !removed.contains(&c.passage))
        .collect();
    let mut record = Record::new(start());
    record.salt = Some(B64::encode(&[input.salt; 16]));
    record.entries.push(Entry::Request {
        request: ItemRequest::ReadFile {
            path: "src/db.mjs".into(),
        },
        reason: input.reason,
        added: None,
        refused: Some("declined".into()),
        at: 1,
    });

    let root = tenuo::SigningKey::from_bytes(&[2; 32]);
    let root_binding = sharer
        .sign(&root_binding_message(&root.public_key().to_bytes()))
        .to_bytes();
    let msg = approval_message(
        decision,
        &commitment,
        &removed,
        &record.digest().expect("a record has a digest"),
        &checks_digest(&checks).expect("checks have a digest"),
    );
    let approval = root.sign(&msg).to_bytes();
    let review = Review { decision, removed };
    let bundle = Bundle::new(
        endpoint,
        root.public_key().to_bytes(),
        root_binding,
        &review,
        &salted,
        approval,
        record,
        checks,
    );
    let approved = match bundle.verify(&endpoint) {
        Ok(approved) => approved,
        Err(e) => panic!("an honest approval does not verify: {e}"),
    };
    let expected: String = salted
        .iter()
        .zip(1u32..)
        .map(|(p, id)| {
            let shown = match review.removed.contains(&id) {
                true => REMOVED,
                false => p.passage.text.as_str(),
            };
            format!("{}{}{shown}", p.passage.sep, p.passage.prefix)
        })
        .collect();
    assert_eq!(approved.text, expected);
    assert_eq!(approved.decision, decision);
    assert_eq!(approved.removed, review.removed.len());

    let mut json = serde_json::to_vec(&bundle).expect("a bundle encodes");
    let at = input.tamper_at as usize % (json.len() + 1);
    match input.tamper {
        Tamper::Set(b) if at < json.len() => json[at] = b,
        Tamper::Insert(b) => json.insert(at, b),
        Tamper::Remove if at < json.len() => {
            json.remove(at);
        }
        _ => return,
    }
    if let Ok(tampered) = serde_json::from_slice::<Bundle>(&json)
        && let Ok(again) = tampered.verify(&endpoint)
    {
        let words = |a: &Approved| Approved {
            text: String::new(),
            ..a.clone()
        };
        assert_eq!(
            words(&again),
            words(&approved),
            "a tampered bundle verifies"
        );
        assert_eq!(
            contents(&tampered),
            contents(&bundle),
            "a tampered bundle verifies to other passages"
        );
    }
});

/// Each passage's text, or a removed passage's hash, without the layout.
fn contents(bundle: &Bundle) -> Vec<String> {
    bundle
        .passages
        .iter()
        .map(|p| match p {
            BundlePassage::Kept { passage, .. } => format!("kept {}", passage.text),
            BundlePassage::Removed { hash, .. } => format!("removed {}", hash.0),
        })
        .collect()
}

fn start() -> Start {
    Start {
        manifest: B64::encode(&[0u8; 32]),
        policy_source: "acme/app".into(),
        policy_commit: "c0ffee".into(),
        repository: "acme/app".into(),
        workflow: "guestpass-triage.yml".into(),
        workflow_sha: None,
        run_id: "1".into(),
        actor_id: "2".into(),
        holder: B64::encode(&[3u8; 32]),
        at: 0,
        runner: None,
        workflow_check: None,
        sandbox: None,
        repository_id: None,
        claim: None,
    }
}
