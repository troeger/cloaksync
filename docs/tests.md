# Tests

## Unit Tests

The unit tests check the logic without a cluster or Keycloak. They are in tests/.

```bash
make test
```

## End-to-End Tests

The end-to-end tests check the deployed CloakSync in the [test environment](minikube.md). They need the cluster with Keycloak and CloakSync deployed, and the Keycloak port-forward.

```bash
make test-e2e
```

- Each test reads the expected state through the Kubernetes and Keycloak APIs, for example a namespace with its role binding, or the attributes in the user profile.
- CloakSync works in a loop, so a test asks for the state until it is there. After a timeout, the test fails.
- To check that something does not happen, a test waits until CloakSync has surely run. Then the state must stay absent for more than two runs.
- Before the namespace tests, CloakSync stops and the namespaces of the test users are deleted. Then CloakSync starts again, so the tests always see a first run.
