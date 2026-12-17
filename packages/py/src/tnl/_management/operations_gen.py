# generated from the public control contract; do not edit.

OPERATIONS: dict[str, tuple[str, str, int]] = {
    "approveIntegration": ("POST", "/v1/integration-setups/{reference}", 200),
    "createDeployment": ("POST", "/v1/projects/{project_key}/deployments", 201),
    "createDeploymentPublisherEnrollment": (
        "POST",
        "/v1/projects/{project_key}/deployments/{deployment}/publisher-enrollments",
        201,
    ),
    "createIntegration": ("POST", "/v1/integrations", 201),
    "deleteDeployment": ("DELETE", "/v1/projects/{project_key}/deployments/{deployment}", 204),
    "getDeployment": ("GET", "/v1/projects/{project_key}/deployments/{deployment}", 200),
    "getDeploymentPublisher": (
        "GET",
        "/v1/projects/{project_key}/deployments/{deployment}/publishers/{publisher}",
        200,
    ),
    "getIntegrationSetup": ("GET", "/v1/integration-setups/{reference}", 200),
    "listDeploymentPublishers": (
        "GET",
        "/v1/projects/{project_key}/deployments/{deployment}/publishers",
        200,
    ),
    "listDeployments": ("GET", "/v1/projects/{project_key}/deployments", 200),
    "listIntegrationPublishers": ("GET", "/v1/integrations/{integration_id}/publishers", 200),
    "listIntegrations": ("GET", "/v1/integrations", 200),
    "removeIntegration": ("DELETE", "/v1/integrations/{integration_id}", 204),
    "renameIntegration": ("PATCH", "/v1/integrations/{integration_id}", 204),
    "revokeDeploymentPublisher": (
        "DELETE",
        "/v1/projects/{project_key}/deployments/{deployment}/publishers/{publisher}",
        204,
    ),
    "setIntegrationUse": ("PUT", "/v1/integrations/{integration_id}/use", 204),
    "updateDeployment": ("PATCH", "/v1/projects/{project_key}/deployments/{deployment}", 200),
}
