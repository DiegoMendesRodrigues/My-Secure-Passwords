"""Tests of the catalog of information types and credential structures."""

import pytest

from my_secure_passwords.core import structures

EXPECTED_TYPES = {
    "access",
    "financial",
    "identity",
    "notes",
    "licenses",
    "it",
}


def test_there_are_six_information_types():
    assert len(structures.TYPES) == 6
    assert {item.key for item in structures.TYPES} == EXPECTED_TYPES


def test_information_type_keys_are_unique():
    keys = [item.key for item in structures.TYPES]
    assert len(keys) == len(set(keys))


def test_there_are_thirty_four_structures():
    assert len(structures.STRUCTURES) == 34


def test_structure_kinds_are_unique():
    kinds = [item.kind for item in structures.STRUCTURES]
    assert len(kinds) == len(set(kinds))


def test_every_structure_belongs_to_a_known_type():
    known = {item.key for item in structures.TYPES}
    for item in structures.STRUCTURES:
        assert item.information_type in known, item.kind


def test_every_type_has_at_least_one_structure():
    for item in structures.TYPES:
        assert structures.structures_of(item.key), item.key


def test_structures_per_type_match_the_catalog():
    counts = {
        item.key: len(structures.structures_of(item.key))
        for item in structures.TYPES
    }
    assert counts == {
        "access": 4,
        "financial": 5,
        "identity": 6,
        "notes": 6,
        "licenses": 6,
        "it": 7,
    }


def test_structures_of_keeps_the_display_order():
    kinds = [item.kind for item in structures.structures_of("access")]
    assert kinds == ["web_login", "email_account", "passkey", "app_password"]


def test_structures_of_unknown_type_is_empty():
    assert structures.structures_of("nothing") == ()


@pytest.mark.parametrize(
    "item", structures.STRUCTURES, ids=lambda item: item.kind
)
def test_field_keys_are_unique_within_a_structure(item):
    keys = [field.key for field in item.fields]
    assert len(keys) == len(set(keys))


@pytest.mark.parametrize(
    "item", structures.STRUCTURES, ids=lambda item: item.kind
)
def test_every_structure_has_fields_and_labels(item):
    assert item.fields
    assert item.label
    for field in item.fields:
        assert field.key
        assert field.label


@pytest.mark.parametrize(
    "item", structures.STRUCTURES, ids=lambda item: item.kind
)
def test_required_fields_are_flagged_as_required(item):
    for field in item.fields:
        assert isinstance(field.required, bool)


def test_web_login_is_the_default_structure():
    assert structures.DEFAULT_KIND == "web_login"
    assert structures.field_keys("web_login") == (
        "url",
        "username",
        "password",
    )


def test_web_login_requires_user_name_and_password():
    required = {
        field.key
        for field in structures.structure("web_login").fields
        if field.required
    }
    assert required == {"username", "password"}


def test_core_keys_are_url_username_and_password():
    assert structures.CORE_KEYS == ("url", "username", "password")


def test_password_field_is_secret_in_every_structure_that_has_one():
    for item in structures.STRUCTURES:
        for field in item.fields:
            if field.key == "password":
                assert field.secret, item.kind


def test_card_number_is_secret_and_required():
    number = next(
        field
        for field in structures.structure("card").fields
        if field.key == "number"
    )
    assert number.secret
    assert number.required


def test_known_kind_is_returned_as_its_structure():
    item = structures.structure("card")
    assert item.kind == "card"
    assert item.information_type == "financial"


def test_unknown_kind_is_a_web_login():
    assert structures.structure("no_such_kind").kind == "web_login"
    assert structures.structure("").kind == "web_login"


def test_is_known_tells_the_kinds_of_this_version():
    assert structures.is_known("card")
    assert not structures.is_known("no_such_kind")
    assert not structures.is_known("")


def test_information_type_of_a_structure():
    assert structures.information_type("ssh_key").key == "it"
    assert structures.information_type("confidential").key == "notes"


def test_information_type_of_an_unknown_kind_is_access():
    assert structures.information_type("no_such_kind").key == "access"


def test_field_keys_follow_the_structure():
    assert structures.field_keys("card") == (
        "holder",
        "number",
        "expiry",
        "cvv",
        "pin",
        "bank",
        "brand",
    )


def test_field_keys_of_an_unknown_kind_are_those_of_a_web_login():
    assert structures.field_keys("no_such_kind") == structures.field_keys(
        "web_login"
    )


@pytest.mark.parametrize(
    ("kind", "expected"),
    [
        ("web_login", True),
        ("email_account", True),
        ("app_password", True),
        ("ssh_key", True),
        ("server", True),
        ("card", False),
        ("api_key", False),
        ("confidential", False),
        ("router_wifi", True),
    ],
)
def test_has_login_tells_structures_with_user_and_password(kind, expected):
    assert structures.has_login(kind) is expected


def test_has_login_of_an_unknown_kind_is_true_as_a_web_login():
    assert structures.has_login("no_such_kind")


# E-mail fields, SSH keys, Wi-Fi routers and medical records


def test_every_structure_named_e_mail_has_an_e_mail_field():
    named = [
        item
        for item in structures.STRUCTURES
        if item.label.startswith("E-mail")
    ]
    assert named, "no structure is named E-mail"
    for item in named:
        labels = [field.label for field in item.fields]
        assert any(label.startswith("E-mail") for label in labels), item.kind


def test_email_account_has_an_e_mail_user_name_and_an_account_name():
    item = structures.structure("email_account")
    assert structures.field_keys("email_account") == (
        "url",
        "username",
        "password",
        "account",
        "recovery_email",
        "phone",
    )
    username = next(field for field in item.fields if field.key == "username")
    assert username.label == "E-mail"
    assert username.required
    account = next(field for field in item.fields if field.key == "account")
    assert account.label == "Account name"


def test_registration_email_user_name_is_labelled_e_mail():
    username = next(
        field
        for field in structures.structure("registration_email").fields
        if field.key == "username"
    )
    assert username.label == "E-mail"


def test_ssh_key_has_host_port_key_name_user_name_password_and_keys():
    assert structures.field_keys("ssh_key") == (
        "host",
        "port",
        "key_name",
        "username",
        "password",
        "private_key",
        "public_key",
    )
    assert "passphrase" not in structures.field_keys("ssh_key")


def test_ssh_key_has_an_optional_port_right_after_the_host():
    item = structures.structure("ssh_key")
    port = next(field for field in item.fields if field.key == "port")
    assert port.label == "Port"
    assert not port.required
    assert structures.field_keys("ssh_key")[:2] == ("host", "port")


def test_ssh_key_needs_user_name_and_password_but_not_the_private_key():
    item = structures.structure("ssh_key")
    required = {field.key for field in item.fields if field.required}
    assert required == {"username", "password"}
    password = next(field for field in item.fields if field.key == "password")
    assert password.label == "Password or passphrase"
    private = next(
        field for field in item.fields if field.key == "private_key"
    )
    assert private.kind == structures.MULTILINE
    assert private.secret
    assert not private.required


def test_router_wifi_has_user_name_and_password_in_that_order():
    keys = structures.field_keys("router_wifi")
    assert keys.index("password") == keys.index("username") + 1
    required = {
        field.key
        for field in structures.structure("router_wifi").fields
        if field.required
    }
    assert required == {"ssid", "password"}


def test_medical_record_needs_its_date_after_the_patient():
    item = structures.structure("medical")
    assert structures.field_keys("medical")[:2] == ("patient", "record_date")
    required = {field.key for field in item.fields if field.required}
    assert required == {"patient", "record_date"}
    record_date = next(
        field for field in item.fields if field.key == "record_date"
    )
    assert record_date.label == "Record date"
