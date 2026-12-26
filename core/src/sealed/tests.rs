use super::*;

const SIZES: [usize; 2] = [64, 128];
const OVERHEAD: usize = 1 + NONCE_LEN + TAG_LEN;

struct Fixture {
    rng: Rng,
    key: EpochKey,
    group_id: [u8; 16],
}

impl Fixture {
    fn new(label: &str) -> Self {
        let rng = Rng::for_test(&format!("sealed-{label}"));
        Self {
            key: EpochKey::new(&rng.array().unwrap()),
            group_id: rng.array().unwrap(),
            rng,
        }
    }

    fn place(&self) -> Place<'_> {
        Place {
            label: b"test/label",
            group_id: &self.group_id,
            epoch: 7,
            sizes: &SIZES,
        }
    }

    fn seal(&self, text: &[u8]) -> Vec<u8> {
        seal(&self.rng, &self.key, &self.place(), text).unwrap()
    }

    /// `padded` as [`seal`] would send it, whatever it holds.
    fn seal_raw(&self, padded: &[u8]) -> Vec<u8> {
        let nonce = self.rng.array().unwrap();
        let ct = aead_seal(self.key.as_bytes(), &nonce, &self.place().aad(), padded).unwrap();
        [&[VERSION], nonce.as_slice(), &ct].concat()
    }

    fn open(&self, sealed: &[u8]) -> std::result::Result<Vec<u8>, SealError> {
        open(&self.key, &self.place(), sealed).map(|text| text.to_vec())
    }
}

#[test]
fn a_seal_opens_and_its_size_tells_only_the_bucket() {
    let f = Fixture::new("sizes");
    let fits = |size: usize| size - OVERHEAD - LEN_LEN;
    for (len, size) in [
        (0, 64),
        (1, 64),
        (fits(64), 64),
        (fits(64) + 1, 128),
        (fits(128), 128),
    ] {
        let text = vec![9; len];
        let sealed = f.seal(&text);
        assert_eq!(sealed.len(), size, "{len}");
        assert_eq!(f.open(&sealed), Ok(text));
    }
    assert_eq!(
        seal(&f.rng, &f.key, &f.place(), &vec![9; fits(128) + 1]),
        Err(SealError::TooLong)
    );
}

#[test]
fn a_seal_opens_only_in_its_place() {
    let f = Fixture::new("place");
    let sealed = f.seal(b"text");
    let other: [u8; 16] = f.rng.array().unwrap();
    let place = f.place();
    for wrong in [
        Place {
            label: b"test/other",
            ..place
        },
        Place {
            group_id: &other,
            ..place
        },
        Place { epoch: 8, ..place },
    ] {
        assert_eq!(
            open(&f.key, &wrong, &sealed).unwrap_err(),
            SealError::Seal,
            "{wrong:?}"
        );
    }
    let key = EpochKey::new(&f.rng.array().unwrap());
    assert_eq!(open(&key, &place, &sealed).unwrap_err(), SealError::Seal);
}

#[test]
fn every_changed_byte_is_refused() {
    let f = Fixture::new("bytes");
    let sealed = f.seal(b"text");
    for i in 0..sealed.len() {
        let mut changed = sealed.clone();
        changed[i] ^= 1;
        let err = if i == 0 {
            SealError::Version
        } else {
            SealError::Seal
        };
        assert_eq!(f.open(&changed), Err(err), "byte {i}");
    }
}

#[test]
fn the_form_is_checked_before_the_seal() {
    let f = Fixture::new("form");
    let sealed = f.seal(b"text");
    assert_eq!(f.open(&[]), Err(SealError::Form));
    assert_eq!(f.open(&sealed[..63]), Err(SealError::Form));
    assert_eq!(f.open(&[&sealed[..], &[0]].concat()), Err(SealError::Form));
    // Another version may have other sizes.
    assert_eq!(f.open(&[1]), Err(SealError::Version));
}

#[test]
fn padding_that_is_not_zeros_is_refused() {
    let f = Fixture::new("padding");
    let honest = pad(b"text", OVERHEAD, &SIZES).unwrap();
    assert_eq!(f.open(&f.seal_raw(&honest)), Ok(b"text".to_vec()));
    let mut last = honest.to_vec();
    *last.last_mut().unwrap() = 1;
    let mut first = honest.to_vec();
    first[LEN_LEN + 4] = 1;
    let mut over = honest.to_vec();
    over[..LEN_LEN].copy_from_slice(&32u32.to_be_bytes());
    let mut huge = honest.to_vec();
    huge[..LEN_LEN].copy_from_slice(&u32::MAX.to_be_bytes());
    for padded in [last, first, over, huge] {
        assert_eq!(f.open(&f.seal_raw(&padded)), Err(SealError::Padding));
    }
    assert_eq!(unpad(&[0, 0, 0]), Err(SealError::Padding));
}

#[test]
fn a_ciphertext_shorter_than_a_nonce_does_not_open() {
    let f = Fixture::new("short");
    assert_eq!(aead_open(f.key.as_bytes(), b"", &[0; 11]), Ok(None));
}

#[test]
fn debug_shows_no_key() {
    let f = Fixture::new("debug");
    assert_eq!(format!("{:?}", f.key.clone()), "EpochKey { .. }");
}

#[test]
fn a_failure_of_this_side_refuses_nothing() {
    let refused = || Error::Unauthorized("test");
    assert_eq!(SealError::from(Error::Rng).or(refused()), Error::Rng);
    assert_eq!(SealError::Seal.or(refused()), refused());
}
