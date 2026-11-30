from apps.api.source_safety import contains_secret_material


def test_detects_github_personal_access_token():
    assert contains_secret_material("GITHUB_TOKEN = 'ghp_" + "A" * 36 + "'")


def test_detects_private_key_material():
    assert contains_secret_material("-----BEGIN PRIVATE KEY-----\\nexample")


def test_detects_credential_assignment():
    assert contains_secret_material('client_secret = "this-is-a-long-secret-value-1234567890"')


def test_does_not_flag_environment_variable_lookup():
    assert not contains_secret_material('API_KEY = os.getenv("API_KEY")')



def test_detects_stripe_secret_key():
    assert contains_secret_material("STRIPE_SECRET = 'sk_live_" + "A" * 24 + "'")
