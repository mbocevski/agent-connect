//! Fuzz target: opening sealed re-sync requests, and parsing the requests.
#![no_main]

use std::sync::{Arc, LazyLock};
use std::time::Duration;

use agentconnect_core::clock::FakeClock;
use agentconnect_core::resync::seal::{Outer, ResyncKey, open_request, seal_request};
use agentconnect_core::resync::{RequestFields, ResyncRequest};
use agentconnect_core::{Client, Identity, Invite, MemoryStore, Rng};
use libfuzzer_sys::fuzz_target;

// Whoever was in the group in one of its epochs can seal a request, and the
// relay passes on any bytes as one (SPEC §9.6). Nothing may panic. A parsed
// request is exactly its canonical bytes, and a changed `ct` that still opens
// gives the request that was sealed. The first byte picks the target.
struct Sealed {
    sender: String,
    keys: Vec<(u64, ResyncKey)>,
    request: ResyncRequest,
    ct: Vec<u8>,
}

impl Sealed {
    fn outer(&self) -> Outer<'_> {
        Outer {
            group_id: &self.request.group_id,
            epoch: self.request.epoch,
            sender: &self.sender,
        }
    }

    fn open(&self, ct: &[u8]) -> Option<ResyncRequest> {
        let key_of = |epoch| {
            let key = self.keys.iter().find(|(e, _)| *e == epoch)?;
            Some(key.1.clone())
        };
        open_request(&self.outer(), key_of, ct).ok().flatten()
    }
}

static SEALED: LazyLock<Sealed> = LazyLock::new(|| {
    let clock = Arc::new(FakeClock::default());
    let rng = Rng::for_test("fuzz/resync");
    let identity = Identity::generate(&rng).unwrap();
    let instance = identity.create_instance(&rng, clock.as_ref()).unwrap();
    let client = Client::new(
        MemoryStore::new(),
        Rng::for_test("fuzz/resync/client"),
        instance,
        clock,
    )
    .unwrap();
    let hour = Duration::from_secs(3600);
    let invite = Invite::create(client.rng(), client.clock(), "relay.example", hour).unwrap();
    let joining = client.create_join_request(invite.secret(), "f").unwrap();
    let fields = RequestFields {
        group_id: rng.array().unwrap(),
        epoch: 9,
        last_sent: 7,
        leaves: vec![rng.array().unwrap(), rng.array().unwrap()],
        key_package: joining.key_package,
        issued_at: 1_800_000_000,
        lifetime_secs: 3600,
    };
    let request = ResyncRequest::sign(client.instance(), fields).unwrap();
    let key = |epoch| (epoch, ResyncKey::new(&rng.array().unwrap()));
    let mut sealed = Sealed {
        sender: client.instance().mailbox_id(),
        keys: [9, 8, 4].map(key).to_vec(),
        request,
        ct: Vec::new(),
    };
    sealed.ct = seal_request(&rng, &sealed.outer(), &sealed.keys, &sealed.request).unwrap();
    assert_eq!(sealed.open(&sealed.ct).as_ref(), Some(&sealed.request));
    sealed
});

fuzz_target!(|data: &[u8]| {
    let Some((&pick, data)) = data.split_first() else {
        return;
    };
    let s = &*SEALED;
    match pick % 3 {
        0 => {
            if let Ok(request) = ResyncRequest::from_json(data) {
                assert_eq!(request.to_json(), data);
            }
        }
        // The head as it comes, so that the version, the count and the order
        // of the epochs are what changes, in a `ct` of a size that is read.
        1 => {
            let mut ct = s.ct.clone();
            let n = data.len().min(ct.len());
            ct[..n].copy_from_slice(&data[..n]);
            assert!(s.open(&ct).is_none_or(|r| r == s.request));
            let _ = s.open(data);
        }
        _ => {
            let mut ct = s.ct.clone();
            for edit in data.as_chunks::<3>().0 {
                let at = usize::from(u16::from_be_bytes([edit[0], edit[1]])) % ct.len();
                ct[at] ^= edit[2];
            }
            assert!(s.open(&ct).is_none_or(|r| r == s.request));
        }
    }
});
