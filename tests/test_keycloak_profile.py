import copy
import json
import unittest
from datetime import UTC, date, datetime
from pathlib import Path

from keycloak_profile import (
    DEADLINE_ATTRIBUTE,
    EXTENSION_REQUESTED_ATTRIBUTE,
    LAST_EXTENSION_ATTRIBUTE,
    last_extension_at,
    upsert_cloaksync_fields,
    user_attributes_after_extension,
    user_attributes_with_deadline,
)

FIXTURES = Path(__file__).parent / "fixtures"


def load_fixture(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text())


# The user profile of a new realm, as Keycloak 26.3.2 returns it.
DEFAULT_PROFILE = load_fixture("user_profile_default.json")
# The default profile with the CloakSync attributes and attribute group added.
PROFILE_WITH_CLOAKSYNC = load_fixture("user_profile_with_cloaksync.json")


class KeycloakProfileTest(unittest.TestCase):
    def test_default_profile_gets_cloaksync_fields(self) -> None:
        """
        Given: the user profile of a new realm.
        When: the CloakSync fields are upserted.
        Then: the CloakSync attributes and attribute group come after the
              built-in ones, and the built-in ones stay unchanged.
        """
        profile = copy.deepcopy(DEFAULT_PROFILE)

        updated_profile = upsert_cloaksync_fields(profile)

        self.assertEqual(updated_profile, PROFILE_WITH_CLOAKSYNC)

    def test_profile_with_cloaksync_fields_stays_the_same(self) -> None:
        """
        Given: a user profile that already has the current CloakSync fields.
        When: the CloakSync fields are upserted again.
        Then: the profile is unchanged, so CloakSync does not write it again.
        """
        profile = copy.deepcopy(PROFILE_WITH_CLOAKSYNC)

        updated_profile = upsert_cloaksync_fields(profile)

        self.assertEqual(updated_profile, PROFILE_WITH_CLOAKSYNC)

    def test_outdated_attribute_is_replaced_in_place(self) -> None:
        """
        Given: a user profile with an outdated deadline attribute between the
               built-in attributes.
        When: the CloakSync fields are upserted.
        Then: the deadline attribute is the current one and keeps its position.
        """
        profile = copy.deepcopy(DEFAULT_PROFILE)
        outdated_deadline = {"name": DEADLINE_ATTRIBUTE, "displayName": "Old label"}
        profile["attributes"].insert(1, outdated_deadline)

        updated_profile = upsert_cloaksync_fields(profile)

        current_deadline = next(
            attribute
            for attribute in PROFILE_WITH_CLOAKSYNC["attributes"]
            if attribute["name"] == DEADLINE_ATTRIBUTE
        )
        self.assertEqual(updated_profile["attributes"][1], current_deadline)

    def test_given_profile_is_not_changed(self) -> None:
        """
        Given: the user profile of a new realm.
        When: the CloakSync fields are upserted.
        Then: the given profile is the same as before, because CloakSync
              compares it with the result to decide whether to write.
        """
        profile = copy.deepcopy(DEFAULT_PROFILE)

        upsert_cloaksync_fields(profile)

        self.assertEqual(profile, DEFAULT_PROFILE)

    def test_profile_without_attributes_is_rejected(self) -> None:
        """
        Given: a user profile without attributes, for example from a bad read.
        When: the CloakSync fields are upserted.
        Then: it fails, because writing the result back would remove the
              built-in attributes.
        """
        profile = {"groups": copy.deepcopy(DEFAULT_PROFILE["groups"])}

        with self.assertRaises(ValueError):
            upsert_cloaksync_fields(profile)

    def test_duplicate_cloaksync_attribute_is_rejected(self) -> None:
        """
        Given: a user profile that has the deadline attribute twice.
        When: the CloakSync fields are upserted.
        Then: it fails, because it is not clear which entry to replace.
        """
        profile = copy.deepcopy(DEFAULT_PROFILE)
        profile["attributes"] += [{"name": DEADLINE_ATTRIBUTE}] * 2

        with self.assertRaises(ValueError):
            upsert_cloaksync_fields(profile)


DEADLINE = date(2027, 3, 21)


class UserAttributesTest(unittest.TestCase):
    def test_user_without_deadline_gets_it(self) -> None:
        """
        Given: a user without any attributes.
        When: the deadline is set.
        Then: the user has the deadline as an ISO date.
        """
        updated_attributes = user_attributes_with_deadline({}, DEADLINE)

        self.assertEqual(updated_attributes, {DEADLINE_ATTRIBUTE: ["2027-03-21"]})

    def test_old_deadline_is_replaced_and_other_attributes_stay(self) -> None:
        """
        Given: a user with an old deadline and a requested extension.
        When: the deadline is set.
        Then: the deadline is the new one, and the requested extension stays.
        """
        attributes = {
            DEADLINE_ATTRIBUTE: ["2026-01-01"],
            EXTENSION_REQUESTED_ATTRIBUTE: ["true"],
        }

        updated_attributes = user_attributes_with_deadline(attributes, DEADLINE)

        self.assertEqual(
            updated_attributes,
            {
                DEADLINE_ATTRIBUTE: ["2027-03-21"],
                EXTENSION_REQUESTED_ATTRIBUTE: ["true"],
            },
        )

    def test_user_with_current_deadline_stays_the_same(self) -> None:
        """
        Given: a user who already has the current deadline.
        When: the deadline is set.
        Then: the attributes are unchanged, so CloakSync does not write the user.
        """
        attributes = {DEADLINE_ATTRIBUTE: ["2027-03-21"]}

        updated_attributes = user_attributes_with_deadline(attributes, DEADLINE)

        self.assertEqual(updated_attributes, attributes)

    def test_given_attributes_are_not_changed(self) -> None:
        """
        Given: a user with an old deadline.
        When: the deadline is set.
        Then: the given attributes are the same as before, because CloakSync
              compares them with the result to decide whether to write.
        """
        attributes = {DEADLINE_ATTRIBUTE: ["2026-01-01"]}

        user_attributes_with_deadline(attributes, DEADLINE)

        self.assertEqual(attributes, {DEADLINE_ATTRIBUTE: ["2026-01-01"]})


EXTENDED_AT = datetime(2026, 12, 18, 11, 15, tzinfo=UTC)


class ExtensionTest(unittest.TestCase):
    def test_extension_stores_the_time_and_clears_the_box(self) -> None:
        """
        Given: a user who ticked the box and has a deadline.
        When: CloakSync extends the namespace.
        Then: the time of the extension is stored, the box is cleared, and the
              deadline stays for the deadline update.
        """
        attributes = {
            EXTENSION_REQUESTED_ATTRIBUTE: ["true"],
            DEADLINE_ATTRIBUTE: ["2027-03-21"],
        }

        updated_attributes = user_attributes_after_extension(attributes, EXTENDED_AT)

        self.assertEqual(
            updated_attributes,
            {
                LAST_EXTENSION_ATTRIBUTE: ["2026-12-18T11:15:00+00:00"],
                DEADLINE_ATTRIBUTE: ["2027-03-21"],
            },
        )
        self.assertIn(EXTENSION_REQUESTED_ATTRIBUTE, attributes)

    def test_stored_extension_is_read_back(self) -> None:
        """
        Given: a user whose namespace was extended, and a user whose namespace never was.
        When: CloakSync reads the time of the last extension.
        Then: it gets the stored time for the first one, and none for the second one.
        """
        attributes = user_attributes_after_extension({}, EXTENDED_AT)

        self.assertEqual(last_extension_at(attributes), EXTENDED_AT)
        self.assertIsNone(last_extension_at({}))


if __name__ == "__main__":
    unittest.main()
