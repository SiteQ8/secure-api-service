import pytest

from src.service import passwords, tokens, validation
from src.service.config import WrongSetting, load
from src.service.limits import MOST_KEYS, Limiter
from src.service.validation import Text


@pytest.mark.real_cost
def test_a_password_matches_itself_and_nothing_else():
    kept = passwords.keep("correct horse battery")
    assert passwords.matches("correct horse battery", kept)
    assert not passwords.matches("correct horse batterz", kept)
    assert kept != passwords.keep("correct horse battery")
    assert kept.startswith("scrypt$32768$8$3$") and "horse" not in kept


def test_the_same_letters_typed_another_way_match():
    assert passwords.matches("cafe\u0301 long enough", passwords.keep("caf\u00e9 long enough"))


@pytest.mark.parametrize("password", ["short", "x" * 129, "aaaaaaaaaaaaaaaa", "my-name-is-ali-2027"])
def test_weak_passwords_are_turned_down(password):
    assert passwords.complaint(password, "Ali")


def test_a_good_password_is_taken():
    assert passwords.complaint("correct horse battery", "ali") == ""


def test_a_token_can_be_read_until_it_ends():
    token = tokens.write("u", "s", b"k", 900, now=1000)
    assert tokens.read(token, b"k", now=1899)["sub"] == "u"
    with pytest.raises(tokens.BadToken):
        tokens.read(token, b"k", now=1900)


def test_the_limit_opens_again():
    now = [0.0]
    limiter = Limiter(2, 60, lambda: now[0])
    assert [limiter.wait("a"), limiter.wait("a"), limiter.wait("a"), limiter.wait("b")] == [0, 0, 60, 0]
    now[0] = 60
    assert limiter.wait("a") == 0


def test_the_counts_cannot_fill_the_memory():
    limiter = Limiter(1, 60, lambda: 0.0)
    for i in range(MOST_KEYS + 500):
        limiter.wait(str(i))
    assert len(limiter.seen) <= MOST_KEYS


FIELDS = {"name": Text(1, 5), "note": Text(0, 9, required=False)}


def test_a_right_body_is_read():
    assert validation.read('{"name": "سدرة"}'.encode(), FIELDS) == {"name": "سدرة", "note": ""}


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"[]",
        b"{",
        b'{"name": 5}',
        b'{"name": ""}',
        b'{"name": "abcdef"}',
        b'{"note": "x"}',
        b'{"name": "a", "role": "admin"}',
        b'{"name": "a", "name": "b"}',
        b'{"name": NaN}',
        b'{"name": "a\\u0000"}',
        b'{"name": "\\ud800"}',
        b"\xff\xfe",
        b"[" * 100000,
    ],
)
def test_a_wrong_body_is_refused(body):
    with pytest.raises(validation.BadBody):
        validation.read(body, FIELDS)


@pytest.mark.parametrize(
    "env",
    [
        {"ENVIRONMENT": "production"},
        {"ENVIRONMENT": "production", "SECRET_KEY": "x" * 31},
        {"ENVIRONMENT": "prod"},
        {"DATABASE_URL": "postgresql://localhost/db"},
        {"CORS_ORIGINS": "*"},
        {"PORT": "0"},
        {"ACCESS_TOKEN_MINUTES": "a day"},
    ],
)
def test_the_service_does_not_start_with_a_wrong_setting(env):
    with pytest.raises(WrongSetting):
        load(env)


def test_a_development_server_makes_its_own_key():
    assert load({}).secret != load({}).secret
