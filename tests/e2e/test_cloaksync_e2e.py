"""
End-to-end tests against the minikube test environment.

The tests check the state that the deployed CloakSync produces in Kubernetes
and Keycloak. They wait for that state with a timeout.

They need the test environment with CloakSync deployed.
The user profile test also needs the Keycloak port-forward. If something is
missing, the tests are skipped.

The tests delete and recreate the namespaces of the test users. They only use
the cloaksync-test kube context, so they cannot change another cluster.
"""

import time
import unittest
from collections.abc import Callable

from keycloak import KeycloakAdmin
from keycloak.exceptions import KeycloakConnectionError
from kubernetes import client, config
from kubernetes.client.rest import ApiException

KUBE_CONTEXT = "cloaksync-test"
CLOAKSYNC_NAMESPACE = "cloaksync-test"
CLOAKSYNC_DEPLOYMENT = "cloaksync-test"
CLOAKSYNC_POD_SELECTOR = "app.kubernetes.io/name=cloaksync"

KEYCLOAK_URL = "http://localhost:8080"
KEYCLOAK_REALM = "cluster"
# The test-only admin account from deployment/k8s/test/keycloak/deployment.yml.
KEYCLOAK_ADMIN_USERNAME = "admin"
KEYCLOAK_ADMIN_PASSWORD = "admin"

# The test users from deployment/k8s/test/keycloak/realm-cluster.json.
# Member of the configured user group.
GROUP_MEMBER = "alice"
# Member of a subgroup of the configured user group.
SUBGROUP_MEMBER = "bob"
# Member of a user group that has the configured realm role.
ROLE_GROUP_MEMBER = "carol"
# Member of a user group without access.
NO_ACCESS_USER = "dave"
TEST_USERS = [GROUP_MEMBER, SUBGROUP_MEMBER, ROLE_GROUP_MEMBER, NO_ACCESS_USER]

OWNER_ROLE_BINDING = "namespace-owner"

# CS_EXPIRY_EXTENSION_DAYS from .env.default, which the test environment does not override.
EXTENSION_DAYS = 150

# Long enough for the pod to start and for several runs of CloakSync. The poll
# interval in deployment/k8s/test/cloaksync/cloaksync.env is 10 seconds.
TIMEOUT_SECONDS = 120
# A namespace that should not exist must stay missing for this long. It covers
# at least two runs of CloakSync.
ABSENCE_SECONDS = 25


def eventually(
    check: Callable[[], bool],
    description: str,
    timeout_seconds: float = TIMEOUT_SECONDS,
) -> None:
    """Waits until the check is true. Fails after the timeout."""
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        if check():
            return
        time.sleep(1)
    raise AssertionError(
        f"Timed out after {timeout_seconds} s waiting until {description}."
    )


def consistently(
    check: Callable[[], bool], description: str, duration_seconds: float
) -> None:
    """Fails as soon as the check is false. Passes if it stays true for the whole duration."""
    deadline = time.monotonic() + duration_seconds
    while time.monotonic() < deadline:
        if not check():
            raise AssertionError(f"Expected that {description}, but it changed.")
        time.sleep(1)


def connect_to_cluster() -> client.ApiClient:
    """A client for the test cluster only. Skips the tests if it is not reachable."""
    try:
        api_client = config.new_client_from_config(context=KUBE_CONTEXT)
        client.AppsV1Api(api_client).read_namespaced_deployment(
            CLOAKSYNC_DEPLOYMENT, CLOAKSYNC_NAMESPACE
        )
    except Exception as error:
        raise unittest.SkipTest(
            f"The test environment is not reachable through the kube context '{KUBE_CONTEXT}': {error}"
        ) from error
    return api_client


def connect_to_keycloak() -> KeycloakAdmin:
    """A Keycloak admin client for the test realm. Skips the tests if Keycloak is not reachable."""
    keycloak_admin = KeycloakAdmin(
        server_url=KEYCLOAK_URL,
        username=KEYCLOAK_ADMIN_USERNAME,
        password=KEYCLOAK_ADMIN_PASSWORD,
        realm_name=KEYCLOAK_REALM,
        user_realm_name="master",
    )
    try:
        keycloak_admin.get_realm(KEYCLOAK_REALM)
    except KeycloakConnectionError as error:
        raise unittest.SkipTest(
            f"Keycloak is not reachable at {KEYCLOAK_URL}. Start the port-forward from docs/minikube.md."
        ) from error
    return keycloak_admin


def namespace_exists(core_api: client.CoreV1Api, name: str) -> bool:
    try:
        core_api.read_namespace(name)
    except ApiException as error:
        if error.status == 404:
            return False
        raise
    return True


def owner_role_binding_exists(
    rbac_api: client.RbacAuthorizationV1Api, namespace: str
) -> bool:
    try:
        rbac_api.read_namespaced_role_binding(OWNER_ROLE_BINDING, namespace)
    except ApiException as error:
        if error.status == 404:
            return False
        raise
    return True


def scale_cloaksync(apps_api: client.AppsV1Api, replicas: int) -> None:
    apps_api.patch_namespaced_deployment_scale(
        CLOAKSYNC_DEPLOYMENT, CLOAKSYNC_NAMESPACE, {"spec": {"replicas": replicas}}
    )


def reset_test_namespaces(api_client: client.ApiClient) -> None:
    """
    Puts the cluster back to the state before the first run of CloakSync, then starts CloakSync again.

    CloakSync stops first, so it cannot create the namespaces again during the reset.
    """
    core_api = client.CoreV1Api(api_client)
    apps_api = client.AppsV1Api(api_client)

    scale_cloaksync(apps_api, replicas=0)
    # CloakSync ignores the stop signal, so its pod only stops after the grace period of 30 seconds.
    eventually(
        lambda: (
            not core_api.list_namespaced_pod(
                CLOAKSYNC_NAMESPACE, label_selector=CLOAKSYNC_POD_SELECTOR
            ).items
        ),
        "the CloakSync pod is gone",
    )
    for user in TEST_USERS:
        try:
            core_api.delete_namespace(user)
        except ApiException as error:
            if error.status != 404:
                raise
    eventually(
        lambda: not any(namespace_exists(core_api, user) for user in TEST_USERS),
        "the namespaces of the test users are gone",
    )
    scale_cloaksync(apps_api, replicas=1)


class NamespaceTest(unittest.TestCase):
    """CloakSync creates a namespace for each user with access, and only for them."""

    core_api: client.CoreV1Api
    rbac_api: client.RbacAuthorizationV1Api

    @classmethod
    def setUpClass(cls) -> None:
        api_client = connect_to_cluster()
        cls.core_api = client.CoreV1Api(api_client)
        cls.rbac_api = client.RbacAuthorizationV1Api(api_client)
        reset_test_namespaces(api_client)

    def test_member_of_the_user_group_gets_a_namespace(self) -> None:
        """
        Given: alice is a direct member of the configured user group.
        When: CloakSync runs.
        Then: alice gets a namespace with the owner role binding.
        """
        eventually(
            lambda: owner_role_binding_exists(self.rbac_api, GROUP_MEMBER),
            f"namespace '{GROUP_MEMBER}' has the owner role binding",
        )

    def test_member_of_a_subgroup_gets_a_namespace(self) -> None:
        """
        Given: bob is a member of a subgroup of the configured user group.
        When: CloakSync runs.
        Then: bob gets a namespace with the owner role binding.
        """
        eventually(
            lambda: owner_role_binding_exists(self.rbac_api, SUBGROUP_MEMBER),
            f"namespace '{SUBGROUP_MEMBER}' has the owner role binding",
        )

    def test_member_of_a_group_with_the_role_gets_a_namespace(self) -> None:
        """
        Given: carol is a member of a user group that has the configured realm role.
        When: CloakSync runs.
        Then: carol gets a namespace with the owner role binding.
        """
        eventually(
            lambda: owner_role_binding_exists(self.rbac_api, ROLE_GROUP_MEMBER),
            f"namespace '{ROLE_GROUP_MEMBER}' has the owner role binding",
        )

    def test_user_without_access_gets_no_namespace(self) -> None:
        """
        Given: dave is only a member of a user group without access.
        When: CloakSync runs several times.
        Then: dave gets no namespace.
        """
        # Wait for a namespace that CloakSync creates, so that it has surely run.
        eventually(
            lambda: namespace_exists(self.core_api, GROUP_MEMBER),
            f"namespace '{GROUP_MEMBER}' exists",
        )
        consistently(
            lambda: not namespace_exists(self.core_api, NO_ACCESS_USER),
            f"namespace '{NO_ACCESS_USER}' does not exist",
            ABSENCE_SECONDS,
        )


class UserProfileTest(unittest.TestCase):
    """CloakSync adds its attributes and attribute group to the Keycloak user profile."""

    keycloak_admin: KeycloakAdmin

    @classmethod
    def setUpClass(cls) -> None:
        connect_to_cluster()
        cls.keycloak_admin = connect_to_keycloak()

    def test_user_profile_has_the_cloaksync_fields(self) -> None:
        """
        Given: the deployed CloakSync with the expiry check on.
        When: CloakSync runs.
        Then: the user profile has the CloakSync attributes and attribute group.
        """

        def has_cloaksync_fields() -> bool:
            profile = self.keycloak_admin.get_realm_users_profile()
            attribute_names = {attribute["name"] for attribute in profile["attributes"]}
            group_names = {group["name"] for group in profile.get("groups", [])}
            return {
                "namespace_extension_requested",
                "namespace_deadline",
            } <= attribute_names and ("namespace" in group_names)

        eventually(has_cloaksync_fields, "the user profile has the CloakSync fields")


if __name__ == "__main__":
    unittest.main()
