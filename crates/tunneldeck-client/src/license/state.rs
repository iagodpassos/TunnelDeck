//! Where this copy stands: in its evaluation, licensed, or past both. Pure:
//! the day, the license files' contents and what was recorded come in, and
//! the status comes out with the record to keep.

use serde::{Deserialize, Serialize};

use super::key::{self, Day, KeyError, License};
use super::{GRACE_DAYS, Kind, Reason, State, Status, Summary, TRIAL_DAYS};

/// What is kept between runs, in the user's data folder.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    /// The first day this copy was used: the evaluation counts from it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_use: Option<String>,
    /// The first day a version the license does not cover was used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grace: Option<Grace>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grace {
    /// x.y
    pub line: String,
    pub since: String,
}

/// This build, as the license sees it.
pub struct Build<'a> {
    /// x.y
    pub line: &'a str,
    /// When that line first came out.
    pub released: Day,
    pub keys: &'a [(&'a str, [u8; 32])],
}

/// A license file's contents, or why it could not be read.
pub type Found = Option<Result<String, String>>;

pub fn evaluate(today: Day, build: &Build<'_>, user: Found, system: Found, record: &Record) -> (Status, Record) {
    let mut record = record.clone();
    let first_use = match record.first_use.as_deref().and_then(Day::parse) {
        Some(day) => day,
        None => {
            record.first_use = Some(today.to_string());
            today
        }
    };

    let mut problem = None;
    let mut licenses: Vec<(License, bool)> = Vec::new();
    for (found, system) in [(user, false), (system, true)] {
        match found.map(|r| r.and_then(|text| key::verify(&text, build.keys).map_err(|e: KeyError| e.to_string()))) {
            Some(Ok(license)) => licenses.push((license, system)),
            // the user's own file first: that one they can fix
            Some(Err(e)) => problem = problem.or(Some(e)),
            None => {}
        }
    }
    let covers = |l: &License| build.released <= l.payload.updates_until();
    // the one that covers this version, else the one that came closest
    let best = licenses.into_iter().max_by_key(|(l, _)| (covers(l), l.payload.updates_until()));
    if best.is_some() {
        problem = None;
    }
    let summary = best.as_ref().map(|(l, system)| Summary {
        id: l.payload.id.clone(),
        kind: l.payload.kind,
        name: l.payload.name.clone(),
        email: l.payload.email.clone(),
        org: l.payload.org.clone().filter(|_| l.payload.kind == Kind::Organization),
        seats: l.payload.seats,
        updates_until: l.payload.updates_until.clone(),
        updates_ended: l.payload.updates_until() < today,
        covers: covers(l),
        system: *system,
    });

    let make = |state: State, until: Option<Day>, reason: Option<Reason>, license: Option<Summary>| Status {
        state,
        until: until.map(|d| d.plus(-1).to_string()),
        days_left: until.map(|d| (d.0 - today.0).clamp(0, TRIAL_DAYS.max(GRACE_DAYS))),
        reason,
        license,
        problem: problem.clone(),
        ..Status::new(State::Licensed)
    };

    if summary.as_ref().is_some_and(|s| s.covers) {
        record.grace = None;
        return (make(State::Licensed, None, None, summary), record);
    }

    // the day new connections stop opening, for each
    let trial_end = first_use.plus(TRIAL_DAYS);
    let trial = (today < trial_end).then_some(trial_end);
    let grace = summary.as_ref().and_then(|_| {
        let since = match &record.grace {
            Some(g) if g.line == build.line => Day::parse(&g.since).unwrap_or(today),
            _ => {
                record.grace = Some(Grace { line: build.line.into(), since: today.to_string() });
                today
            }
        };
        let end = since.plus(GRACE_DAYS);
        (today < end).then_some(end)
    });
    let status = match (trial, grace) {
        (Some(t), g) if g.is_none_or(|g| t >= g) => make(State::Trial, Some(t), None, summary),
        (_, Some(g)) => make(State::Grace, Some(g), None, summary),
        _ => {
            let reason = if summary.is_some() { Reason::NotCovered } else { Reason::TrialOver };
            make(State::Required, None, Some(reason), summary)
        }
    };
    (status, record)
}

#[cfg(test)]
mod tests {
    use super::super::key::tests::{payload, sign, test_key};
    use super::*;

    fn day(text: &str) -> Day {
        Day::parse(text).unwrap()
    }

    fn build<'a>(keys: &'a [(&'a str, [u8; 32])], released: &str) -> Build<'a> {
        Build { line: "1.4", released: day(released), keys }
    }

    fn used_since(first: &str) -> Record {
        Record { first_use: Some(first.into()), grace: None }
    }

    #[test]
    fn the_evaluation_counts_from_the_first_use() {
        let (status, record) = evaluate(day("2027-03-01"), &build(&[], "2027-02-01"), None, None, &Record::default());
        assert_eq!(status.state, State::Trial);
        assert_eq!(status.days_left, Some(60));
        assert_eq!(status.until.as_deref(), Some("2027-04-29"));
        assert_eq!(record.first_use.as_deref(), Some("2027-03-01"));

        let (status, _) = evaluate(day("2027-04-29"), &build(&[], "2027-02-01"), None, None, &record);
        assert_eq!((status.state, status.days_left), (State::Trial, Some(1)));
        let (status, kept) = evaluate(day("2027-04-30"), &build(&[], "2027-02-01"), None, None, &record);
        assert_eq!((status.state, status.reason), (State::Required, Some(Reason::TrialOver)));
        assert!(!status.allows_new_connections());
        assert_eq!(kept, record);
    }

    #[test]
    fn a_license_covers_the_versions_of_its_year_for_good() {
        let (pair, entry) = test_key("t1");
        let keys = [entry];
        let text = sign(&pair, &payload("t1", "2028-01-10"));
        let old = used_since("2026-01-01");
        // a version of the year, long after the updates ended
        for today in ["2027-06-01", "2031-06-01"] {
            let (status, _) = evaluate(day(today), &build(&keys, "2028-01-10"), Some(Ok(text.clone())), None, &old);
            assert_eq!(status.state, State::Licensed, "{today}");
            let license = status.license.unwrap();
            assert!(license.covers);
            assert_eq!(license.updates_ended, today > "2028-01-10");
        }
    }

    #[test]
    fn a_newer_version_has_thirty_days_then_stops_opening_connections() {
        let (pair, entry) = test_key("t1");
        let keys = [entry];
        let text = sign(&pair, &payload("t1", "2028-01-10"));
        let newer = build(&keys, "2028-03-01");
        let (status, record) = evaluate(day("2028-03-05"), &newer, Some(Ok(text.clone())), None, &used_since("2027-01-01"));
        assert_eq!((status.state, status.days_left), (State::Grace, Some(30)));
        assert_eq!(status.until.as_deref(), Some("2028-04-03"));
        assert!(!status.license.as_ref().unwrap().covers);
        assert_eq!(record.grace, Some(Grace { line: "1.4".into(), since: "2028-03-05".into() }));
        assert!(status.allows_new_connections());

        let (status, _) = evaluate(day("2028-04-04"), &newer, Some(Ok(text.clone())), None, &record);
        assert_eq!((status.state, status.reason), (State::Required, Some(Reason::NotCovered)));
        // the next line starts its own thirty days
        let next = Build { line: "1.5", ..newer };
        let (status, again) = evaluate(day("2028-06-01"), &next, Some(Ok(text)), None, &record);
        assert_eq!(status.state, State::Grace);
        assert_eq!(again.grace.unwrap().line, "1.5");
    }

    #[test]
    fn a_new_computer_gets_its_evaluation_even_with_an_old_license() {
        let (pair, entry) = test_key("t1");
        let keys = [entry];
        let text = sign(&pair, &payload("t1", "2028-01-10"));
        let (status, _) = evaluate(day("2029-01-01"), &build(&keys, "2028-12-01"), Some(Ok(text)), None, &Record::default());
        assert_eq!((status.state, status.days_left), (State::Trial, Some(60)));
        assert!(status.license.is_some());
    }

    #[test]
    fn a_renewal_covers_the_newer_version_again() {
        let (pair, entry) = test_key("t1");
        let keys = [entry];
        let renewed = sign(&pair, &payload("t1", "2029-01-10"));
        let mut record = used_since("2026-01-01");
        record.grace = Some(Grace { line: "1.4".into(), since: "2028-03-05".into() });
        let (status, record) = evaluate(day("2028-05-01"), &build(&keys, "2028-03-01"), Some(Ok(renewed)), None, &record);
        assert_eq!(status.state, State::Licensed);
        assert_eq!(record.grace, None);
    }

    #[test]
    fn the_organizations_license_counts_when_the_users_does_not() {
        let (pair, entry) = test_key("t1");
        let keys = [entry];
        let mut org = payload("t1", "2028-12-31");
        org.kind = Kind::Organization;
        org.org = Some("Example Ltd".into());
        org.seats = 40;
        let mine = sign(&pair, &payload("t1", "2027-06-01"));
        let theirs = sign(&pair, &org);
        let (status, _) =
            evaluate(day("2028-05-01"), &build(&keys, "2028-03-01"), Some(Ok(mine)), Some(Ok(theirs)), &used_since("2026-01-01"));
        assert_eq!(status.state, State::Licensed);
        let license = status.license.unwrap();
        assert!(license.system);
        assert_eq!((license.org.as_deref(), license.seats), (Some("Example Ltd"), 40));
    }

    #[test]
    fn a_damaged_file_is_told_and_does_not_count() {
        let (_, entry) = test_key("t1");
        let keys = [entry];
        let (status, _) = evaluate(
            day("2027-03-01"),
            &build(&keys, "2027-02-01"),
            Some(Ok("TD1-nonsense".into())),
            Some(Err("could not read it".into())),
            &used_since("2027-01-01"),
        );
        assert_eq!(status.state, State::Trial);
        assert_eq!(status.problem.as_deref(), Some("the license is damaged"));
        assert_eq!(status.license, None);
    }

    #[test]
    fn the_days_left_never_exceed_the_evaluation() {
        let (status, _) = evaluate(day("2026-01-01"), &build(&[], "2026-01-01"), None, None, &used_since("2027-03-01"));
        assert_eq!(status.days_left, Some(60));
    }
}
