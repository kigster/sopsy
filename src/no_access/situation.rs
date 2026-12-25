//! Why none of the keys here is on the list of a file.

use std::collections::BTreeSet;

use crate::config::Recipient;

use super::members::owner_of;

/// What sopsy knows about a user who cannot open a file.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Situation {
    /// Their request to join is pending.
    RequestWaiting { name: String },
    /// They are an active member, with a key here that the file does not list.
    MemberLeftOut { name: String },
    /// None of their keys is on the list. `namesake` is a member on it who has
    /// their user name.
    NotListed { namesake: Option<String> },
}

/// `None` unless sopsy knows that no key here is among `recipients`. `holds` is
/// `None` for a key sopsy cannot tell about.
pub(super) fn of(
    recipients: &BTreeSet<String>,
    members: &[Recipient],
    username: Option<&str>,
    holds: &dyn Fn(&str) -> Option<bool>,
) -> Option<Situation> {
    if recipients.is_empty() || recipients.iter().any(|key| holds(key) != Some(false)) {
        return None;
    }
    let is_namesake =
        |member: &&Recipient| username.is_some() && member.username.as_deref() == username;
    let has_key_here = |member: &&Recipient| holds(&member.public_key) == Some(true);
    let mine = |pending: bool| {
        let of_state = move |member: &&Recipient| member.is_pending() == pending;
        members.iter().filter(of_state).find(has_key_here)
    };
    if let Some(member) = mine(false) {
        let name = member.name.clone();
        return Some(Situation::MemberLeftOut { name });
    }
    let pending = mine(true).or_else(|| {
        members
            .iter()
            .filter(|member| member.is_pending())
            .find(is_namesake)
    });
    if let Some(member) = pending {
        let name = member.name.clone();
        return Some(Situation::RequestWaiting { name });
    }
    let namesake = recipients
        .iter()
        .filter_map(|key| owner_of(members, key))
        .find(is_namesake)
        .map(|member| member.name.clone());
    Some(Situation::NotListed { namesake })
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
    fn nothing_is_said_of_a_key_that_is_listed_or_unknown() {
        let listed = BTreeSet::from(["a".to_string(), "b".to_string()]);
        for answer in [Some(true), None] {
            let holds = move |key: &str| if key == "b" { answer } else { Some(false) };
            assert_eq!(of(&listed, &[], None, &holds), None);
        }
        assert_eq!(of(&BTreeSet::new(), &[], None, &|_| Some(false)), None);
    }

    #[test]
    fn a_request_is_found_by_its_key_or_its_user_name() {
        let listed = BTreeSet::from(["a".to_string()]);
        let waiting = |name: &str| {
            Some(Situation::RequestWaiting {
                name: name.to_string(),
            })
        };
        let members = [member("Ada", "mine", "someone", true)];
        let holds = |key: &str| Some(key == "mine");
        assert_eq!(of(&listed, &members, Some("ada"), &holds), waiting("Ada"));
        let members = [member("Ada", "elsewhere", "ada", true)];
        assert_eq!(of(&listed, &members, Some("ada"), &holds), waiting("Ada"));
        // Without a user name, a member without one is nobody's namesake.
        let nameless = [Recipient::pending("Bo", "elsewhere", "now")];
        assert_eq!(
            of(&listed, &nameless, None, &holds),
            Some(Situation::NotListed { namesake: None })
        );
    }
}
