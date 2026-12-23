use super::card::{APPLETS, Card, transmit};
use super::hid::{REPORT_BYTES, Report, crc16};
use super::*;
use ::hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::rc::Rc;
use std::thread::sleep;

const SECRET: [u8; 20] = [3; 20];
const SEED: [u8; 32] = [0xab; 32];
const SERIAL: u32 = 12_345_678;

/// The answer of a key. A key takes the bytes at the end that are the same as the last one for padding.
fn answer(secret: &[u8], data: &[u8]) -> Vec<u8> {
    let last = data[data.len() - 1];
    let end = data.iter().rposition(|byte| *byte != last).map_or(0, |index| index + 1);
    let mut mac = Hmac::<Sha1>::new_from_slice(secret).unwrap();
    mac.update(&data[..end]);
    mac.finalize().into_bytes().to_vec()
}

fn expected(secret: &[u8]) -> Vec<u8> {
    answer(secret, &padded(&SEED).unwrap())
}

/// The device side of the HID protocol.
struct Key {
    secret: [u8; 20],
    command: u8,
    /// How many reads the key waits for a touch.
    touch: usize,
    waiting: usize,
    frame: [u8; 70],
    pending: VecDeque<[u8; REPORT_BYTES]>,
    damaged: bool,
}

type SharedKey = Rc<RefCell<Key>>;

fn key(secret: [u8; 20], command: u8, touch: usize) -> SharedKey {
    let (frame, pending) = ([0; 70], VecDeque::new());
    Rc::new(RefCell::new(Key { secret, command, touch, waiting: 0, frame, pending, damaged: false }))
}

impl Key {
    fn respond(&mut self, mut data: Vec<u8>) {
        data.extend((!crc16(&data)).to_le_bytes());
        if self.damaged {
            data[0] ^= 1;
        }
        data.resize(data.len().next_multiple_of(7), 0);
        for (index, part) in data.as_chunks::<7>().0.iter().enumerate() {
            let mut report = [0x40 | index as u8; REPORT_BYTES];
            report[..7].copy_from_slice(part);
            self.pending.push_back(report);
        }
        // The sequence goes back to zero at the end.
        self.pending.push_back([0, 0, 0, 0, 0, 0, 0, 0x40]);
    }

    fn process(&mut self) {
        let payload = self.frame[..64].to_vec();
        assert_eq!(self.frame[65..67], crc16(&payload).to_le_bytes());
        match self.frame[64] {
            0x10 => self.respond(SERIAL.to_be_bytes().to_vec()),
            command if command == self.command => {
                self.respond(answer(&self.secret, &payload));
                self.waiting = self.touch;
            }
            _ => {}
        }
    }
}

struct Interface(SharedKey);

impl Transport for Interface {
    fn get(&mut self) -> Result<Report, HardwareKeyError> {
        let mut key = self.0.borrow_mut();
        let status = [0, 5, 4, 3, 7, 3, 0, 0];
        Ok(Zeroizing::new(if key.waiting > 0 {
            key.waiting -= 1;
            [0, 5, 4, 3, 7, 3, 0, 0x20]
        } else {
            key.pending.pop_front().unwrap_or(status)
        }))
    }

    fn set(&mut self, report: &[u8; REPORT_BYTES]) -> Result<(), HardwareKeyError> {
        let mut key = self.0.borrow_mut();
        let status = report[7];
        if status == 0xff {
            key.pending.clear();
        } else if status & 0x80 != 0 {
            let index = usize::from(status & 0x1f);
            if index == 0 {
                key.frame = [0; 70];
            }
            key.frame[index * 7..index * 7 + 7].copy_from_slice(&report[..7]);
            if index == 9 {
                key.process();
            }
        }
        Ok(())
    }
}

/// One card, by the applet that it has.
#[derive(Clone, Default)]
struct FakeCard {
    applet: Option<usize>,
    secret: [u8; 20],
    serial: Option<u32>,
    slow: Duration,
    asked: Rc<Cell<usize>>,
    /// The status that the serial number gets instead of an answer: a card that was removed.
    removed: bool,
}

struct FakeConnection<'a>(&'a FakeCard);

impl Card for FakeConnection<'_> {
    fn exchange(&self, apdu: &[u8]) -> Result<(Secret, u16), HardwareKeyError> {
        let card = self.0;
        let done = |data: Vec<u8>, status| Ok((Zeroizing::new(data), status));
        if apdu[1] == 0xa4 {
            assert_eq!(usize::from(apdu[4]), apdu.len() - 5);
            let known = card.applet.is_some_and(|applet| apdu[5..] == *APPLETS[applet]);
            return done(vec![], if known { 0x9000 } else { 0x6a82 });
        }
        if apdu == [0, 1, 0x10, 0] {
            return match card.serial {
                _ if card.removed => Err(NOT_READ),
                Some(serial) => done(serial.to_be_bytes().to_vec(), 0x9000),
                None => done(vec![], 0x6d00),
            };
        }
        card.asked.set(card.asked.get() + 1);
        sleep(card.slow);
        assert_eq!((apdu[0], apdu[1], apdu[4], apdu.len()), (0, 1, 64, 69));
        if apdu[2] == 0x38 { done(answer(&card.secret, &apdu[5..]), 0x9000) } else { done(vec![], 0x6a80) }
    }
}

#[derive(Default)]
struct Fake {
    keys: Vec<Result<SharedKey, HardwareKeyError>>,
    cards: Vec<FakeCard>,
}

impl Sources for Fake {
    fn usb(&self) -> Vec<Open> {
        let open = |key: &Result<SharedKey, HardwareKeyError>| -> Open {
            let key = key.clone();
            Box::new(move || Ok(Box::new(Interface(key?))))
        };
        self.keys.iter().map(open).collect()
    }

    fn readers(&self) -> Option<Box<dyn Readers + '_>> {
        if self.cards.is_empty() { None } else { Some(Box::new(FakeReaders(&self.cards))) }
    }
}

struct FakeReaders<'a>(&'a [FakeCard]);

impl Readers for FakeReaders<'_> {
    fn names(&self) -> Vec<Vec<u8>> {
        // The last reader is empty.
        (0..=self.0.len()).map(|index| vec![index as u8]).collect()
    }

    fn connect(&self, reader: &[u8]) -> Option<Box<dyn Card + '_>> {
        let card = self.0.get(usize::from(reader[0]))?;
        Some(Box::new(FakeConnection(card)))
    }
}

fn soon(milliseconds: u64) -> Instant {
    Instant::now() + Duration::from_millis(milliseconds)
}

fn ask(fake: &Fake, timeout: Duration) -> Result<(Vec<Vec<u8>>, bool), HardwareKeyError> {
    let found = search(fake, &SEED, timeout, &mut || {})?;
    Ok((found.found.iter().map(|answer| answer.to_vec()).collect(), found.complete))
}

#[test]
fn a_usb_key_answers_with_and_without_a_touch() {
    for touch in [0, 2] {
        let key = key(SECRET, 0x38, touch);
        let mut touched = 0;
        let challenge = padded(&SEED).unwrap();
        let answer =
            hid::hmac(&mut Interface(key.clone()), 0x38, &challenge, soon(10_000), &mut || touched += 1);
        assert_eq!(answer.unwrap().as_slice(), expected(&SECRET));
        assert_eq!(touched, usize::from(touch > 0));
        // The read mode was reset: the next status report has no pending data.
        assert_eq!(Interface(key).get().unwrap()[7], 0);
    }
}

#[test]
fn a_slot_without_a_secret_and_a_damaged_answer_are_told_apart() {
    let challenge = padded(&SEED).unwrap();
    let key = key(SECRET, 0x30, 0);
    let ask = |command| {
        let mut interface = Interface(key.clone());
        hid::hmac(&mut interface, command, &challenge, soon(5000), &mut || {}).map(|answer| answer.to_vec())
    };
    assert_eq!(ask(0x38), Err(Fault::Rejected));
    assert_eq!(ask(0x30), Ok(expected(&SECRET)));
    assert_eq!(hid::serial(&mut Interface(key.clone()), soon(5000)), Some(SERIAL));
    key.borrow_mut().damaged = true;
    assert_eq!(ask(0x30), Err(Fault::Key(INVALID_ANSWER)));
    assert_eq!(hid::serial(&mut Interface(key.clone()), soon(5000)), None);
}

#[test]
fn a_key_that_nobody_touches_ends_the_search() {
    let fake = Fake { keys: vec![Ok(key(SECRET, 0x38, 1_000_000))], ..Fake::default() };
    assert_eq!(ask(&fake, Duration::from_millis(300)), Err(NOT_TOUCHED));
    // The key stopped its own wait.
    let stopped = key(SECRET, 0x38, 1);
    let mut interface = Interface(stopped.clone());
    let challenge = padded(&SEED).unwrap();
    let mut on_touch = || stopped.borrow_mut().pending.clear();
    let result = hid::hmac(&mut interface, 0x38, &challenge, soon(5000), &mut on_touch);
    assert_eq!(result.err(), Some(Fault::Key(NOT_TOUCHED)));
}

#[test]
fn every_key_and_slot_is_asked() {
    let other = [1; 20];
    let keys = vec![Ok(key(SECRET, 0x38, 0)), Ok(key(other, 0x30, 0)), Ok(key(SECRET, 0x38, 0))];
    let fake = Fake { keys, ..Fake::default() };
    assert!(any_key(&fake));
    assert_eq!(ask(&fake, TOUCH_TIMEOUT), Ok((vec![expected(&SECRET), expected(&other)], true)));
    let empty = Fake { keys: vec![Ok(key(SECRET, 0, 0))], ..Fake::default() };
    assert_eq!(ask(&empty, TOUCH_TIMEOUT), Err(NO_SLOT));
    assert!(!any_key(&Fake::default()));
    assert_eq!(ask(&Fake::default(), TOUCH_TIMEOUT), Err(NO_KEY));
    for challenge in [&[][..], &[0; 65]] {
        assert_eq!(search(&empty, challenge, TOUCH_TIMEOUT, &mut || {}).err(), Some(INVALID_CHALLENGE));
    }
}

#[test]
fn a_card_answers_with_any_known_applet() {
    for applet in 0..APPLETS.len() {
        let card = FakeCard { applet: Some(applet), secret: SECRET, ..FakeCard::default() };
        let fake = Fake { cards: vec![FakeCard::default(), card], ..Fake::default() };
        assert!(any_key(&fake));
        assert_eq!(ask(&fake, TOUCH_TIMEOUT), Ok((vec![expected(&SECRET)], true)));
    }
    // An ID card has no such applet.
    let fake = Fake { cards: vec![FakeCard::default()], ..Fake::default() };
    assert!(!any_key(&fake));
    assert_eq!(ask(&fake, TOUCH_TIMEOUT), Err(NO_SLOT));
}

#[test]
fn an_answer_in_parts_is_put_together() {
    struct Parts;
    impl Card for Parts {
        fn exchange(&self, apdu: &[u8]) -> Result<(Secret, u16), HardwareKeyError> {
            let (data, status) = if apdu == [0, 0xc0, 0, 0, 8] { (12..20, 0x9000) } else { (0..12, 0x6108) };
            Ok((Zeroizing::new(data.collect()), status))
        }
    }
    let (data, status) = transmit(&Parts, &[0, 1, 0x38]).unwrap();
    assert_eq!((data.to_vec(), status), ((0..20).collect(), 0x9000));
}

#[test]
fn a_usb_key_is_not_asked_again_as_a_card_but_other_cards_are() {
    let card = |secret, serial| FakeCard { applet: Some(0), secret, serial, ..FakeCard::default() };
    let (second, nfc) = ([6; 20], [7; 20]);
    let cards = vec![card(SECRET, Some(SERIAL)), card(second, Some(87_654_321)), card(nfc, None)];
    let fake = Fake { keys: vec![Ok(key(SECRET, 0x38, 0))], cards };
    let all = vec![expected(&SECRET), expected(&second), expected(&nfc)];
    assert_eq!(ask(&fake, TOUCH_TIMEOUT), Ok((all, true)));
    assert_eq!((fake.cards[0].asked.get(), fake.cards[1].asked.get()), (0, 2));
    // A key that this user cannot open still answers as a card.
    let denied = HardwareKeyError("denied");
    let fake = Fake { keys: vec![Err(denied)], cards: vec![card(SECRET, Some(SERIAL))] };
    assert_eq!(ask(&fake, TOUCH_TIMEOUT), Ok((vec![expected(&SECRET)], true)));
    assert_eq!(ask(&Fake { keys: vec![Err(denied)], cards: vec![] }, TOUCH_TIMEOUT), Err(denied));
    // A card that leaves while it tells its serial number ends the search.
    let gone = FakeCard { removed: true, ..card(nfc, None) };
    let fake = Fake { keys: vec![Ok(key(SECRET, 0x38, 0))], cards: vec![gone] };
    assert_eq!(ask(&fake, TOUCH_TIMEOUT), Err(NOT_READ));
}

#[test]
fn a_card_is_asked_only_with_time_for_its_touch() {
    let card = FakeCard { applet: Some(0), secret: SECRET, ..FakeCard::default() };
    let mut fake = Fake { cards: vec![card], ..Fake::default() };
    assert_eq!(ask(&fake, CARD_WAIT - Duration::from_secs(1)), Err(NOT_TOUCHED));
    assert_eq!(fake.cards[0].asked.get(), 0);
    // Slot 2 answers slowly, so no time is left for slot 1.
    fake.cards[0].slow = Duration::from_millis(400);
    let result = ask(&fake, CARD_WAIT + Duration::from_millis(200));
    assert_eq!(result, Ok((vec![expected(&SECRET)], false)));
}

#[test]
fn the_first_collection_names_the_interface() {
    let keyboard = [5, 1, 9, 6, 0xa1, 1, 5, 7, 0xc0];
    assert_eq!(hid::top_usage(&keyboard), Some(OTP_USAGE));
    assert_eq!(hid::top_usage(&[6, 0xd0, 0xf1, 9, 1, 0xa1, 1, 0xc0]), Some((0xf1d0, 1)));
    // A long item before the collection is skipped.
    let long = [&[0xfe, 2, 0, 9, 9], &keyboard[..]].concat();
    assert_eq!(hid::top_usage(&long), Some(OTP_USAGE));
    for damaged in [&[][..], &[5], &[0xfe], &[0xfe, 9, 0], &[9, 6, 0xa1, 1], &[5, 1, 9, 6]] {
        assert_eq!(hid::top_usage(damaged), None);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn only_known_vendors_with_a_keyboard_interface_are_listed() {
    let (_folder, root) = crate::testing::private_folder();
    let (keyboard, fido) = ([5, 1, 9, 6, 0xa1, 1, 0xc0], [6, 0xd0, 0xf1, 9, 1, 0xa1, 0xc0]);
    for (name, id, descriptor) in [
        ("hidraw0", "0003:00001050:00000407", &keyboard),
        ("hidraw1", "0003:00001050:00000407", &fido),
        ("hidraw2", "0003:00001D50:000060FC", &keyboard),
        ("hidraw3", "0003:0000046D:0000C31C", &keyboard),
        ("hidraw4", "damaged", &keyboard),
    ] {
        let device = root.join(name).join("device");
        std::fs::create_dir_all(&device).unwrap();
        std::fs::write(device.join("uevent"), format!("HID_ID={id}\nHID_NAME=synthetic\n")).unwrap();
        std::fs::write(device.join("report_descriptor"), descriptor).unwrap();
    }
    std::fs::create_dir(root.join("hidraw5")).unwrap();
    let nodes = usb::devices(&root);
    assert_eq!(nodes, ["/dev/hidraw0", "/dev/hidraw2"].map(std::path::PathBuf::from));
    assert!(usb::devices(&root.join("missing")).is_empty());
}
