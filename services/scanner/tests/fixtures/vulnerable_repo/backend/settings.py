DEBUG = True


def check_internal(requests_client):
    return requests_client.get(
        "https://svc_user:VulnFixturePass99!@internal.local/health",
        verify=False,
    )
