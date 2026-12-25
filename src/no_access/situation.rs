//! Why a user may not be able to open a file.

use std::collections::BTreeSet;

use crate::config::Recipient;
use crate::keystore::Holding;

use super::members::owner_of;

/// What sopsy knows about a user who cannot open a file.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Situation {
    /// A handle here may be for a key on the list.
    CannotTell,
    /// A member on the list has their user name, and that key is not here.
    KeyElsewhere { name: String },
    /// They are an active member, with a key here that the file does not list.
    MemberLeftOut { name: String },
    /// Their request to join is pending. Without a key of it here, only the
    /// user name says that it is theirs.
    RequestWaiting { name: String, has_key_here: bool },
    /// None of their keys is on the list.
    NotListed,
}

/// `None` when a key here is among `recipients`, or one may be that sopsy does
/// not see.
pub(super) fn of(
    recipients: &BTreeSet<String>,
    members: &[Recipient],
    username: Option<&str>,
    holds: &dyn Fn(&str) -> Holding,
) -> Option<Situation> {
    let held: Vec<Holding> = recipients.iter().map(|key| holds(key)).collect();
    if held.is_empty() || held.contains(&Holding::Here) || held.contains(&Holding::Unknown) {
        return None;
    }
    if held.contains(&Holding::Unproven) {
        return Some(Situation::CannotTell);
    }
    let is_namesake =
        |member: &&Recipient| username.is_some() && member.username.as_deref() == username;
    let namesake = recipients
        .iter()
        .filter_map(|key| owner_of(members, key))
        .find(is_namesake);
    if let Some(member) = namesake {
        let name = member.name.clone();
        return Some(Situation::KeyElsewhere { name });
    }
    let has_key_here = |member: &&Recipient| holds(&member.public_key) == Holding::Here;
    let mine = |pending: bool| {
        let of_state = move |member: &&Recipient| member.is_pending() == pending;
        members.iter().filter(of_state).find(has_key_here)
    };
    if let Some(member) = mine(false) {
        let name = member.name.clone();
        return Some(Situation::MemberLeftOut { name });
    }
    let waiting = |member: &Recipient, has_key_here| Situation::RequestWaiting {
        name: member.name.clone(),
        has_key_here,
    };
    if let Some(member) = mine(true) {
        return Some(waiting(member, true));
    }
    let named = members
        .iter()
        .filter(|member| member.is_pending())
        .find(is_namesake);
    Some(named.map_or(Situation::NotListed, |member| waiting(member, false)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member(name: &str, key: &str, username: &str, is_pending: bool) -> Recipient {
        let member = Recipient {
            username: Some(username.into()),
            ..Recipient::new(name, key)
        };
        if is_pending {
            Recipient {
                state: crate::config::MemberState::Pending,
                ..member
            }
        } else {
            member
        }
    }

    #[test]
    fn nothing_is_said_of_a_key_that_is_listed_or_unseen() {
        let listed = BTreeSet::from(["a".to_string(), "b".to_string()]);
        for (second, expected) in [
            (Holding::Here, None),
            (Holding::Unknown, None),
            (Holding::Unproven, Some(Situation::CannotTell)),
            (Holding::NotHere, Some(Situation::NotListed)),
        ] {
            let holds = move |key: &str| if key == "b" { second } else { Holding::NotHere };
            assert_eq!(of(&listed, &[], None, &holds), expected);
        }
        let none = of(&BTreeSet::new(), &[], None, &|_| Holding::NotHere);
        assert_eq!(none, None);
    }

    #[test]
    fn a_request_is_found_by_its_key_or_its_user_name() {
        let listed = BTreeSet::from(["a".to_string()]);
        let waiting = |has_key_here| {
            Some(Situation::RequestWaiting {
                name: "Ada".to_string(),
                has_key_here,
            })
        };
        let holds = |key: &str| {
            if key == "mine" {
                Holding::Here
            } else {
                Holding::NotHere
            }
        };
        let members = [member("Ada", "mine", "someone", true)];
        assert_eq!(of(&listed, &members, Some("ada"), &holds), waiting(true));
        let members = [member("Ada", "elsewhere", "ada", true)];
        assert_eq!(of(&listed, &members, Some("ada"), &holds), waiting(false));
        // Without a user name, a member without one is nobody's namesake.
        let nameless = [Recipient::pending("Bo", "elsewhere", "now")];
        assert_eq!(
            of(&listed, &nameless, None, &holds),
            Some(Situation::NotListed)
        );
    }
}
