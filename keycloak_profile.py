"""
The fields that CloakSync adds to the Keycloak user profile, and their values on each user.

Users see these fields on their account console page. This module holds only
logic. It reads nothing from Keycloak and changes nothing, so it can be tested
without a Keycloak server.
"""

import copy
from datetime import date

# The attribute group that holds the cs attributes on the account console page
ATTRIBUTE_GROUP_NAME = "namespace"
CLOAKSYNC_ATTRIBUTE_GROUP = {
    "name": ATTRIBUTE_GROUP_NAME,
    "displayHeader": "Kubernetes namespace",
}

# The attributes that cs uses for managing a namespace
EXTENSION_REQUESTED_VALUE = "yes"  # value of extension checkbox
EXTENSION_REQUESTED_ATTRIBUTE = "namespace_extension_requested"
DEADLINE_ATTRIBUTE = "namespace_deadline"


# These attributes get displayed on each user profile page in keycloak.
CLOAKSYNC_ATTRIBUTES = [
    {
        # Checkbox to extend namespace
        "name": EXTENSION_REQUESTED_ATTRIBUTE,
        "displayName": "Extend my namespace",
        "group": ATTRIBUTE_GROUP_NAME,
        # Users check the checkmark to extend, so they have editing permissons
        "permissions": {"view": ["admin", "user"], "edit": ["admin", "user"]},
        "validations": {"options": {"options": [EXTENSION_REQUESTED_VALUE]}},
        "annotations": {
            "inputType": "multiselect-checkboxes",
            "inputHelperTextAfter": (
                "Tick the box and click Save. Your namespace is extended within "
                "a couple of minutes."
            ),
        },
        # can only have one requested extension
        "multivalued": False,
    },
    {
        # Label that shows the deadline of the namespace
        "name": DEADLINE_ATTRIBUTE,
        "displayName": "Valid until",
        "group": ATTRIBUTE_GROUP_NAME,
        # Only CloakSync writes the deadline. Users can see it, but not change it.
        "permissions": {"view": ["admin", "user"], "edit": ["admin"]},
        # can only have one namespace deadline
        "multivalued": False,
    },
]


def _upsert_entries_by_name(entries: list[dict], wanted_entries: list[dict]) -> None:
    """Upsert kck profile entries by name with a list of wanted entries, in place.

    A replaced entry keeps its position, so the order on the page stays the same.
    """
    for wanted in wanted_entries:
        # get indeces of entries to update
        positions = [
            i for i, entry in enumerate(entries) if entry.get("name") == wanted["name"]
        ]
        # throw if update position is ambiguous
        if len(positions) > 1:
            raise ValueError(
                f"The user profile has more than one entry named '{wanted['name']}'."
            )
        # insert or update with wanted value
        if positions:
            entries[positions[0]] = copy.deepcopy(wanted)
        else:
            entries.append(copy.deepcopy(wanted))


def upsert_cloaksync_fields(profile_config: dict) -> dict:
    """Adjust the user profile config by upserting cloaksync managed attributes.

    This function does not change any CloakSync-unrelated values. Everything else in the config
    stays as it is.
    """
    profile_config_copy = copy.deepcopy(profile_config)

    # A config without attributes means something went wrong.
    # It should have at least default metadata.
    # Writing it back would remove username, email and the rest.
    if not profile_config_copy.get("attributes"):
        raise ValueError("The user profile config has no attributes.")

    # add the attribute group that holds the cs attributes
    profile_config_copy.setdefault("groups", [])
    _upsert_entries_by_name(
        entries=profile_config_copy["groups"],
        wanted_entries=[CLOAKSYNC_ATTRIBUTE_GROUP],
    )

    # add cs attributes to the new attribute group
    _upsert_entries_by_name(
        entries=profile_config_copy["attributes"], wanted_entries=CLOAKSYNC_ATTRIBUTES
    )

    return profile_config_copy


def user_attributes_with_deadline(
    attributes: dict[str, list[str]], deadline: date
) -> dict[str, list[str]]:
    """The user attributes with the namespace deadline set.

    All other attributes stay as they are. The given attributes are not changed.
    """
    updated_attributes = copy.deepcopy(attributes)
    # Keycloak stores each attribute value as a list of strings.
    updated_attributes[DEADLINE_ATTRIBUTE] = [deadline.isoformat()]
    return updated_attributes
