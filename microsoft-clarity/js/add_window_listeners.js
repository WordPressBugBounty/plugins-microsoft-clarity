const MessageOperation = {
  PROJECT_ID_CHANGE: 1,
  REDIRECT: 2,
  AGENT_ENABLED_CHANGE: 4,
  WORDPRESS_CONNECT: 8,
  WORDPRESS_CONNECTOR_REQUEST: 16,
  WOOCOMMERCE_UCP_SETTINGS_REQUEST: 32,
  WOOCOMMERCE_AI_CONNECTION_LINK_REQUEST: 64,
};

const CONNECTOR_OPERATIONS = {
  status: true,
  connect: true,
  validate_api_key: true,
  submit_api_key: true,
  apply_configuration: true,
  operation_status: true,
  reauthorize: true,
  sync: true,
  disconnect: true,
  email_inbox_status: true,
  email_inbox_begin: true,
  email_inbox_verify: true,
  email_inbox_confirm: true,
  email_inbox_disable: true,
};

// Origin of the embedded Clarity dashboard iframe. Injected from PHP (wp_localize_script) so it
// matches the actual iframe host in every environment (e.g. the local dev host during testing,
// https://clarity.microsoft.com in production). Falls back to production if the value is missing.
const TRUSTED_CLARITY_ORIGIN =
  (typeof window !== "undefined" && window.clarityBrandAgentConfig && window.clarityBrandAgentConfig.trustedOrigin) ||
  "https://clarity.microsoft.com";

const PROJECT_ID_CHANGE_RESULT = "PROJECT_ID_CHANGE_RESULT";
// Eleven capped delays total 35.5 seconds, long enough to outlast Connect's 30-second HTTP timeout.
const PROJECT_ID_CHANGE_MAX_ATTEMPTS = 12;
const PROJECT_ID_CHANGE_RETRY_BASE_MS = 500;
const PROJECT_ID_CHANGE_RETRY_MAX_MS = 4000;
const CONNECTOR_MAXIMUM_SERVICE_COUNT = 200;
const CONNECTOR_MAXIMUM_SERVICE_ID_BYTES = 512;
const CONNECTOR_MAXIMUM_DISPLAY_NAME_LENGTH = 80;

const brandAgentUtf8ByteLength = (value) => {
  let bytes = 0;
  for (let index = 0; index < value.length; index++) {
    const codeUnit = value.charCodeAt(index);
    if (codeUnit <= 0x7f) {
      bytes += 1;
    } else if (codeUnit <= 0x7ff) {
      bytes += 2;
    } else if (codeUnit >= 0xd800 && codeUnit <= 0xdbff) {
      const nextCodeUnit = value.charCodeAt(index + 1);
      if (!(nextCodeUnit >= 0xdc00 && nextCodeUnit <= 0xdfff)) {
        return null;
      }
      bytes += 4;
      index += 1;
    } else if (codeUnit >= 0xdc00 && codeUnit <= 0xdfff) {
      return null;
    } else {
      bytes += 3;
    }
  }
  return bytes;
};

const brandAgentValidServiceId = (value) => {
  const bytes = typeof value === "string" ? brandAgentUtf8ByteLength(value) : null;
  return (
    bytes !== null &&
    bytes > 0 &&
    bytes <= CONNECTOR_MAXIMUM_SERVICE_ID_BYTES &&
    value.trim() === value &&
    !/[\x00-\x1F\x7F]/.test(value)
  );
};

const brandAgentValidDisplayName = (value) => {
  if (value === null) {
    return true;
  }
  const bytes = typeof value === "string" ? brandAgentUtf8ByteLength(value) : null;
  return (
    bytes !== null &&
    value.length > 0 &&
    value.length <= CONNECTOR_MAXIMUM_DISPLAY_NAME_LENGTH &&
    value.trim() === value &&
    !/[\x00-\x1F\x7F-\x9F\u2028\u2029\u200E\u200F\u202A-\u202E\u2066-\u2069]/.test(value)
  );
};

const brandAgentValidUuid = (value) =>
  typeof value === "string" &&
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value);

const brandAgentValidServiceCatalogVersion = (value) =>
  typeof value === "string" && /^v1:[a-f0-9]{64}$/.test(value);

const brandAgentValidAuthorizationState = (value) => {
  const bytes = typeof value === "string" ? brandAgentUtf8ByteLength(value) : null;
  return (
    bytes !== null &&
    bytes > 0 &&
    bytes <= 4096 &&
    value.trim() === value &&
    !/[\x00-\x20\x7F-\x9F\u2028\u2029\u200E\u200F\u202A-\u202E\u2066-\u2069]/.test(value)
  );
};

const brandAgentParseApiKeyConfiguration = (configuration) => {
  if (!configuration || typeof configuration !== "object" || Array.isArray(configuration)) {
    return null;
  }

  if (configuration.mode === "default") {
    return Number.isInteger(configuration.durationMinutes) &&
      configuration.durationMinutes >= 1 &&
      configuration.durationMinutes <= 1440
      ? { mode: "default", durationMinutes: configuration.durationMinutes }
      : null;
  }

  if (configuration.mode === "display_names") {
    if (
      !Array.isArray(configuration.services) ||
      configuration.services.length === 0 ||
      configuration.services.length > CONNECTOR_MAXIMUM_SERVICE_COUNT
    ) {
      return null;
    }

    const serviceIds = new Set();
    const services = [];
    for (const service of configuration.services) {
      if (
        !service ||
        typeof service !== "object" ||
        Array.isArray(service) ||
        !brandAgentValidServiceId(service.serviceId) ||
        serviceIds.has(service.serviceId) ||
        !brandAgentValidDisplayName(service.displayName)
      ) {
        return null;
      }
      serviceIds.add(service.serviceId);
      services.push({
        serviceId: service.serviceId,
        displayName: service.displayName,
      });
    }

    return { mode: "display_names", services };
  }

  if (
    configuration.mode !== "per_service" ||
    !Array.isArray(configuration.services) ||
    configuration.services.length === 0 ||
    configuration.services.length > CONNECTOR_MAXIMUM_SERVICE_COUNT
  ) {
    return null;
  }

  const serviceIds = new Set();
  const services = [];
  for (const service of configuration.services) {
    if (
      !service ||
      typeof service !== "object" ||
      Array.isArray(service) ||
      !brandAgentValidServiceId(service.serviceId) ||
      serviceIds.has(service.serviceId) ||
      !Number.isInteger(service.durationMinutes) ||
      service.durationMinutes < 1 ||
      service.durationMinutes > 1440
    ) {
      return null;
    }
    serviceIds.add(service.serviceId);
    services.push({
      serviceId: service.serviceId,
      durationMinutes: service.durationMinutes,
    });
  }

  return { mode: "per_service", services };
};
let activeProjectChangeRequest = null;
let projectChangeAjaxInFlight = false;
let projectChangeRetryTimer = null;

const isValidProjectId = (id) => {
  if (id === null || id === undefined || typeof id !== "string") {
    return false;
  }
  const pattern = /^[a-zA-Z0-9]*$/;
  return pattern.test(id);
};

const respondToProjectChange = (request, success, payload) => {
  // Older dashboards do not send a request id and keep their historical fire-and-forget flow.
  if (!request.source || !request.requestId) return;

  const response = {
    type: PROJECT_ID_CHANGE_RESULT,
    requestId: request.requestId,
    success: !!success,
  };
  if (!success) {
    response.errorCode = (payload && payload.error_code) || "project_id_update_failed";
    response.message = (payload && payload.message) || "Unable to update the Clarity project.";
  }
  request.source.postMessage(response, TRUSTED_CLARITY_ORIGIN);
};

const logProjectChangeResult = (request, success) => {
  const action = request.isRemoveRequest ? "remove" : "add";
  const project = request.isRemoveRequest ? "." : ` for project ${request.postedMessage?.id}.`;
  const result = success
    ? `${request.isRemoveRequest ? "Removed" : "Added"} Clarity snippet`
    : `Failed to ${action} Clarity snippet`;
  console.log(`${result}${project}`);
};

const persistActiveProjectChange = () => {
  if (projectChangeAjaxInFlight || !activeProjectChangeRequest) return;

  const request = activeProjectChangeRequest;
  projectChangeAjaxInFlight = true;

  jQuery
    .ajax({
      method: "POST",
      url: ajaxurl,
      data: {
        action: "edit_clarity_project_id",
        new_value: request.isRemoveRequest ? "" : request.postedMessage?.id,
        user_must_be_admin: request.postedMessage?.userMustBeAdmin,
        nonce: request.postedMessage?.nonce,
      },
      dataType: "json",
    })
    .done(function (json) {
      projectChangeAjaxInFlight = false;

      if (json && json.success && window.clarityBrandAgentConfig) {
        window.clarityBrandAgentConfig.projectId = request.isRemoveRequest ? "" : request.postedMessage.id;
      }

      // A newer request arrived while this AJAX call was running. Its write must run after this
      // one, even if the stale request succeeded, so the newest project always wins.
      if (request !== activeProjectChangeRequest) {
        persistActiveProjectChange();
        return;
      }

      if (json && json.success) {
        logProjectChangeResult(request, true);
        respondToProjectChange(request, true, json);
        activeProjectChangeRequest = null;
        return;
      }

      // Connect owns the project option while it provisions credentials. Retry only that
      // transient conflict; every other error is terminal and must be surfaced immediately.
      if (json && json.error_code === "connect_in_progress" && request.attempt < PROJECT_ID_CHANGE_MAX_ATTEMPTS) {
        const delay = Math.min(
          PROJECT_ID_CHANGE_RETRY_BASE_MS * Math.pow(2, request.attempt - 1),
          PROJECT_ID_CHANGE_RETRY_MAX_MS,
        );
        request.attempt += 1;
        projectChangeRetryTimer = setTimeout(function () {
          projectChangeRetryTimer = null;
          persistActiveProjectChange();
        }, delay);
        return;
      }

      logProjectChangeResult(request, false);
      respondToProjectChange(request, false, json);
      activeProjectChangeRequest = null;
    })
    .fail(function (xhr) {
      projectChangeAjaxInFlight = false;

      if (request !== activeProjectChangeRequest) {
        persistActiveProjectChange();
        return;
      }

      logProjectChangeResult(request, false);
      respondToProjectChange(request, false, xhr && xhr.responseJSON && xhr.responseJSON.data);
      activeProjectChangeRequest = null;
    });
};

const projectActionCallback = (event) => {
  if (event.origin !== TRUSTED_CLARITY_ORIGIN) return;
  const postedMessage = event?.data;
  if (postedMessage?.operation !== MessageOperation.PROJECT_ID_CHANGE || !isValidProjectId(postedMessage?.id)) {
    return;
  }

  const request = {
    postedMessage: postedMessage,
    isRemoveRequest: postedMessage?.id === "",
    source: event.source,
    requestId: typeof postedMessage?.requestId === "string" ? postedMessage.requestId : "",
    attempt: 1,
  };

  if (activeProjectChangeRequest) {
    respondToProjectChange(activeProjectChangeRequest, false, {
      error_code: "project_change_superseded",
      message: "A newer Clarity project change was requested.",
    });
  }
  activeProjectChangeRequest = request;

  if (projectChangeRetryTimer !== null) {
    clearTimeout(projectChangeRetryTimer);
    projectChangeRetryTimer = null;
  }
  persistActiveProjectChange();
};

const agentsActionCallback = (event) => {
  if (event.origin !== TRUSTED_CLARITY_ORIGIN) return;
  const postedMessage = event?.data;
  if (postedMessage?.operation !== MessageOperation.AGENT_ENABLED_CHANGE) return;

  const isRemoveRequest = postedMessage?.status === false;
  const agent_status = postedMessage?.status === false ? 0 : 1;

  jQuery
    .ajax({
      method: "POST",
      url: ajaxurl,
      data: {
        action: "edit_agent_enabled_status",
        new_value: agent_status,
        user_must_be_admin: postedMessage?.userMustBeAdmin,
        nonce: postedMessage?.nonce,
      },
      dataType: "json",
    })
    .done(function (json) {
      if (!json.success) {
        console.log(
          `Failed to ${isRemoveRequest ? "remove" : "add"} Agent snippet${isRemoveRequest ? "." : ` for project ${postedMessage?.id}.`}`,
        );
      } else {
        console.log(
          `${isRemoveRequest ? "Removed" : "Added"} Agent snippet${isRemoveRequest ? "." : ` for project ${postedMessage?.id}.`}`,
        );
      }
    })
    .fail(function () {
      console.log(
        `Failed to ${isRemoveRequest ? "remove" : "add"} Agent snippet${isRemoveRequest ? "." : ` for project ${postedMessage?.id}.`}`,
      );
    });
};

const redirectActionCallback = (event) => {
  const siteOrigin = window.location.origin;

  // SECURITY: Only accept messages from Clarity dashboard or our own site
  if (event.origin !== TRUSTED_CLARITY_ORIGIN && event.origin !== siteOrigin) {
    return;
  }

  // Check if the message has the correct structure
  const postedMessage = event?.data;
  if (!postedMessage || postedMessage.operation !== MessageOperation.REDIRECT || typeof postedMessage.redirectURL !== "string") {
    return;
  }

  try {
    // WordPress supplies ajaxurl beneath the installation's admin directory, including subdirectories.
    const permalinkUrl = new URL("options-permalink.php", new URL(ajaxurl, siteOrigin));
    const redirectUrl = new URL(postedMessage.redirectURL);

    // SECURITY: Only open this installation's permalink settings, without credentials or extra URL parameters.
    if (permalinkUrl.origin !== siteOrigin || redirectUrl.username || redirectUrl.password || redirectUrl.href !== permalinkUrl.href) {
      return;
    }

    window.open(permalinkUrl.href, "_blank", "noopener,noreferrer");
  } catch {
    return;
  }
};

window.addEventListener("message", redirectActionCallback, false);
window.addEventListener("message", agentsActionCallback, false);
window.addEventListener("message", projectActionCallback, false);

// Plain WordPress (no WooCommerce) Brand Agent connect. The Clarity dashboard embedded in the
// wp-admin iframe asks us to run the server-to-server connect (there is no OAuth popup). We call
// the admin-ajax handler with the same admin nonce used for project-id changes, then post the
// result back to the dashboard iframe so it can advance to the setup page or show a retry.
const brandAgentConnectCallback = (event) => {
  if (event.origin !== TRUSTED_CLARITY_ORIGIN) return;
  const postedMessage = event?.data;
  if (postedMessage?.operation !== MessageOperation.WORDPRESS_CONNECT) return;

  const source = event.source;
  const respond = (type) => {
    if (source) {
      source.postMessage({ type: type }, TRUSTED_CLARITY_ORIGIN);
    }
  };

  const requestData = {
    action: "brandagent_wordpress_connect",
    nonce: postedMessage?.nonce,
  };
  if (Object.prototype.hasOwnProperty.call(postedMessage, "projectId")) {
    requestData.project_id = postedMessage.projectId;
  }

  jQuery
    .ajax({
      method: "POST",
      url: ajaxurl,
      data: requestData,
      dataType: "json",
    })
    .done(function (json) {
      respond(json && json.success ? "WORDPRESS_CONNECT_SUCCESS" : "WORDPRESS_CONNECT_FAILURE");
    })
    .fail(function () {
      respond("WORDPRESS_CONNECT_FAILURE");
    });
};

window.addEventListener("message", brandAgentConnectCallback, false);

// Allowlisted connector operations. A pending reauthorization replacement is bound to the exact
// authorization version observed by the iframe.
// This parent holds the admin-ajax nonce and never forwards HMAC material back.
const brandAgentConnectorCallback = (event) => {
  if (event.origin !== TRUSTED_CLARITY_ORIGIN) return;
  const postedMessage = event?.data;
  if (postedMessage?.operation !== MessageOperation.WORDPRESS_CONNECTOR_REQUEST) return;

  const source = event.source;
  const requestId = typeof postedMessage.requestId === "string" ? postedMessage.requestId : "";
  const operation = typeof postedMessage.connectorOperation === "string" ? postedMessage.connectorOperation : "";
  const providerId = typeof postedMessage.providerId === "string" ? postedMessage.providerId : "";
  const isEmailInboxOperation = operation.startsWith("email_inbox_");
  if (isEmailInboxOperation && event.source !== document.getElementById("clarity-embed-iframe")?.contentWindow) return;
  const hasEmailInbox = Object.prototype.hasOwnProperty.call(postedMessage, "emailInbox");
  const emailInbox = postedMessage.emailInbox;
  const hasReplacePendingAuthorization =
    Object.prototype.hasOwnProperty.call(postedMessage, "replacePendingAuthorization") &&
    postedMessage.replacePendingAuthorization !== undefined;
  const replacePendingAuthorization = postedMessage.replacePendingAuthorization === true;
  const hasExpectedAuthorizationVersion =
    Object.prototype.hasOwnProperty.call(postedMessage, "expectedAuthorizationVersion") &&
    postedMessage.expectedAuthorizationVersion !== undefined;
  const expectedAuthorizationVersion = postedMessage.expectedAuthorizationVersion;
  const hasExpectedConfigurationRevision =
    Object.prototype.hasOwnProperty.call(postedMessage, "expectedConfigurationRevision") &&
    postedMessage.expectedConfigurationRevision !== undefined;
  const expectedConfigurationRevision = postedMessage.expectedConfigurationRevision;
  const hasServiceCatalogVersion =
    Object.prototype.hasOwnProperty.call(postedMessage, "serviceCatalogVersion") &&
    postedMessage.serviceCatalogVersion !== undefined;
  const serviceCatalogVersion = postedMessage.serviceCatalogVersion;
  const hasOperationId =
    Object.prototype.hasOwnProperty.call(postedMessage, "operationId") &&
    postedMessage.operationId !== undefined;
  const operationId = postedMessage.operationId;
  const hasApiKey = Object.prototype.hasOwnProperty.call(postedMessage, "apiKey");
  const hasDurationMinutes =
    Object.prototype.hasOwnProperty.call(postedMessage, "durationMinutes") &&
    postedMessage.durationMinutes !== undefined;
  const hasConfiguration =
    Object.prototype.hasOwnProperty.call(postedMessage, "configuration") &&
    postedMessage.configuration !== undefined;
  const isApiKeyValidation = operation === "validate_api_key";
  const isApiKeySubmission = operation === "submit_api_key";
  const isConfigurationApplication = operation === "apply_configuration";
  const isOperationStatus = operation === "operation_status";
  const isApiKeyOperation = isApiKeyValidation || isApiKeySubmission;
  const hasAuthorizationState =
    (isApiKeySubmission || isApiKeyValidation || isConfigurationApplication || isOperationStatus) &&
    Object.prototype.hasOwnProperty.call(postedMessage, "authorizationState") &&
    postedMessage.authorizationState !== undefined;
  const authorizationState = hasAuthorizationState ? postedMessage.authorizationState : undefined;
  let apiKey = postedMessage.apiKey;
  const apiKeyBytes = typeof apiKey === "string" ? brandAgentUtf8ByteLength(apiKey) : null;
  const durationMinutes = postedMessage.durationMinutes;
  const configuration = isApiKeySubmission || isConfigurationApplication
    ? brandAgentParseApiKeyConfiguration(postedMessage.configuration)
    : null;
  const hasLegacyDuration =
    Number.isInteger(durationMinutes) && durationMinutes >= 1 && durationMinutes <= 1440;
  const validOperationId = brandAgentValidUuid(operationId);
  const validAuthorizationState = brandAgentValidAuthorizationState(authorizationState);
  const validExpectedAuthorizationVersion =
    Number.isInteger(expectedAuthorizationVersion) &&
    expectedAuthorizationVersion > 0 &&
    expectedAuthorizationVersion <= 2147483647;
  const validExpectedConfigurationRevision =
    Number.isInteger(expectedConfigurationRevision) &&
    expectedConfigurationRevision > 0 &&
    expectedConfigurationRevision <= 2147483647;
  const validServiceCatalogVersion = brandAgentValidServiceCatalogVersion(serviceCatalogVersion);
  const nonce =
    typeof window !== "undefined" &&
    window.clarityBrandAgentConfig &&
    window.clarityBrandAgentConfig.connectorNonce
      ? window.clarityBrandAgentConfig.connectorNonce
      : "";

  const respond = (success, data, error) => {
    if (!source) {
      return;
    }
    source.postMessage(
      {
        type: "WORDPRESS_CONNECTOR_RESPONSE",
        requestId: requestId,
        success: !!success,
        data: data || null,
        error: error || null,
      },
      TRUSTED_CLARITY_ORIGIN,
    );
  };

  const clearInMemoryApiKey = () => {
    apiKey = null;
    if (postedMessage && typeof postedMessage === "object" && Object.prototype.hasOwnProperty.call(postedMessage, "apiKey")) {
      delete postedMessage.apiKey;
    }
  };

  if (!requestId || !CONNECTOR_OPERATIONS[operation] || !nonce) {
    clearInMemoryApiKey();
    respond(false, null, { code: "invalid_request", message: "Invalid connector request." });
    return;
  }

  if (isEmailInboxOperation || hasEmailInbox) {
    const expectedKeys = operation === "email_inbox_begin"
      ? ["email", "generation"]
      : operation === "email_inbox_verify" ? ["code", "generation"] : ["generation"];
    const validFields = operation === "email_inbox_status"
      ? !hasEmailInbox
      : emailInbox && typeof emailInbox === "object" && !Array.isArray(emailInbox) &&
        Object.keys(emailInbox).length === expectedKeys.length &&
        expectedKeys.every((key) => Object.prototype.hasOwnProperty.call(emailInbox, key)) &&
        Number.isInteger(emailInbox.generation) && emailInbox.generation >= 0 && emailInbox.generation <= 2147483647 &&
        (operation !== "email_inbox_begin" || (typeof emailInbox.email === "string" &&
          emailInbox.email.length <= 254 && /^[^\s@\x00-\x1f\x7f]+@[^\s@\x00-\x1f\x7f]+$/.test(emailInbox.email))) &&
        (operation !== "email_inbox_verify" || (typeof emailInbox.code === "string" && /^[0-9]{6}$/.test(emailInbox.code.trim())));
    if (!isEmailInboxOperation || providerId !== "email" || !validFields ||
      hasReplacePendingAuthorization || hasExpectedAuthorizationVersion || hasApiKey || hasDurationMinutes || hasConfiguration ||
      hasExpectedConfigurationRevision || hasServiceCatalogVersion || hasOperationId || hasAuthorizationState) {
      respond(false, null, { code: "invalid_request", message: "Invalid inbox request." });
      return;
    }
  }

  const validApiKey =
    isApiKeyOperation &&
    providerId === "housecallpro" &&
    typeof apiKey === "string" &&
    apiKeyBytes !== null &&
    apiKeyBytes <= 4096 &&
    apiKey.trim().length > 0 &&
    !/[\x00-\x1F\x7F-\x9F\u2028\u2029\u200E\u200F\u202A-\u202E\u2066-\u2069]/.test(apiKey);
  const validApiKeySubmissionConfiguration =
    (!hasConfiguration && !hasDurationMinutes) ||
    (hasConfiguration &&
      !hasDurationMinutes &&
      configuration !== null &&
      configuration.mode !== "display_names") ||
    (!hasConfiguration && hasLegacyDuration);
  const validApiKeySubmission =
    validApiKey &&
    isApiKeySubmission &&
    validApiKeySubmissionConfiguration &&
    hasOperationId === hasAuthorizationState &&
    (!hasOperationId || validOperationId) &&
    (!hasAuthorizationState || validAuthorizationState);
  const validConfigurationApplication =
    isConfigurationApplication &&
    providerId === "housecallpro" &&
    !hasApiKey &&
    !hasDurationMinutes &&
    !hasAuthorizationState &&
    hasConfiguration &&
    configuration !== null &&
    (!hasOperationId || validOperationId) &&
    (!hasExpectedConfigurationRevision || validExpectedConfigurationRevision) &&
    (!hasServiceCatalogVersion || validServiceCatalogVersion);
  const validOperationStatus =
    isOperationStatus &&
    providerId === "housecallpro" &&
    hasOperationId &&
    validOperationId &&
    !hasApiKey &&
    !hasDurationMinutes &&
    !hasConfiguration &&
    !hasAuthorizationState;
  if (
    (isApiKeyValidation && (!validApiKey || hasDurationMinutes || hasOperationId || hasAuthorizationState)) ||
    (isApiKeySubmission && !validApiKeySubmission) ||
    (isConfigurationApplication && !validConfigurationApplication) ||
    (isOperationStatus && !validOperationStatus) ||
    (!isApiKeyOperation && hasApiKey) ||
    (!isApiKeySubmission && !isConfigurationApplication && hasConfiguration) ||
    (!isApiKeySubmission && hasDurationMinutes) ||
    (!isApiKeySubmission && !isConfigurationApplication && !isOperationStatus && hasOperationId) ||
    (!isConfigurationApplication && (hasExpectedConfigurationRevision || hasServiceCatalogVersion))
  ) {
    clearInMemoryApiKey();
    respond(false, null, { code: "invalid_request", message: "Invalid connector request." });
    return;
  }

  const validReplacePendingAuthorization =
    !hasReplacePendingAuthorization || typeof postedMessage.replacePendingAuthorization === "boolean";
  const validReauthorizeReplacement =
    operation === "reauthorize" &&
    (!hasReplacePendingAuthorization && !hasExpectedAuthorizationVersion
      ? true
      : validReplacePendingAuthorization &&
        replacePendingAuthorization &&
        hasExpectedAuthorizationVersion &&
        validExpectedAuthorizationVersion);
  const validSubmitReplacement =
    isApiKeySubmission &&
    validReplacePendingAuthorization &&
    (!replacePendingAuthorization
      ? !hasExpectedAuthorizationVersion
      : hasExpectedAuthorizationVersion && validExpectedAuthorizationVersion);
  const validApplyConfigVersion =
    isConfigurationApplication &&
    !hasReplacePendingAuthorization &&
    (!hasExpectedAuthorizationVersion || validExpectedAuthorizationVersion);
  if (
    (hasReplacePendingAuthorization || hasExpectedAuthorizationVersion) &&
    !(validReauthorizeReplacement || validSubmitReplacement || validApplyConfigVersion)
  ) {
    clearInMemoryApiKey();
    respond(false, null, { code: "invalid_request", message: "Invalid connector request." });
    return;
  }

  const requestData = {
    action: "brandagent_connectors",
    nonce: nonce,
    operation: operation,
    providerId: providerId,
  };
  if (isEmailInboxOperation && hasEmailInbox) {
    requestData.emailInbox = operation === "email_inbox_verify"
      ? { generation: emailInbox.generation, code: emailInbox.code.trim() }
      : emailInbox;
  }
  if (replacePendingAuthorization) {
    requestData.replacePendingAuthorization = true;
  }
  if (hasExpectedAuthorizationVersion) {
    requestData.expectedAuthorizationVersion = expectedAuthorizationVersion;
  }
  if (hasOperationId) {
    requestData.operationId = operationId;
  }
  if (isApiKeySubmission && hasAuthorizationState) {
    requestData.authorizationState = authorizationState;
  }
  if (isConfigurationApplication && hasExpectedConfigurationRevision) {
    requestData.expectedConfigurationRevision = expectedConfigurationRevision;
  }
  if (isConfigurationApplication && hasServiceCatalogVersion) {
    requestData.serviceCatalogVersion = serviceCatalogVersion;
  }
  if (isApiKeyOperation) {
    requestData.apiKey = apiKey;
  }
  if (isApiKeySubmission || isConfigurationApplication) {
    if (configuration !== null) {
      requestData.configuration = JSON.stringify(configuration);
    } else if (isApiKeySubmission && hasDurationMinutes) {
      requestData.durationMinutes = durationMinutes;
    }
  }
  clearInMemoryApiKey();

  const buildConnectorError = (payload) => {
    const error = {
      code: (payload && payload.code) || "connector_request_failed",
      message: (payload && payload.message) || "The connector request failed.",
      connector: (payload && payload.connector) || null,
    };
    if (payload && typeof payload === "object") {
      if (Array.isArray(payload.services)) {
        error.services = payload.services;
      }
      if (payload.operation && typeof payload.operation === "object") {
        error.operation = payload.operation;
      }
      if (typeof payload.operationId === "string") {
        error.operationId = payload.operationId;
      }
      if (typeof payload.authorizationCompleted === "boolean") {
        error.authorizationCompleted = payload.authorizationCompleted;
      }
      if (typeof payload.configurationApplied === "boolean") {
        error.configurationApplied = payload.configurationApplied;
      }
      if (typeof payload.configurationErrorCode === "string") {
        error.configurationErrorCode = payload.configurationErrorCode;
      }
    }
    return error;
  };

  const request = jQuery.ajax({
    method: "POST",
    url: ajaxurl,
    data: requestData,
    dataType: "json",
  });
  delete requestData.apiKey;
  delete requestData.authorizationState;

  request
    .done(function (json) {
      if (json && json.success) {
        respond(true, json.data, null);
        return;
      }
      respond(false, null, buildConnectorError(json && json.data));
    })
    .fail(function (xhr) {
      const payload = xhr && xhr.responseJSON && xhr.responseJSON.data;
      respond(false, null, buildConnectorError(payload));
    });
};

window.addEventListener("message", brandAgentConnectorCallback, false);

const UCP_SETTINGS_FEATURES = ["ucpProfilePublication", "poppyProfilePublication"];

let ucpSettingsInFlight = false;

const brandAgentUcpSettingsCallback = (event) => {
  const request = event.data;
  if (!request || typeof request !== "object" || Array.isArray(request) || request.operation !== MessageOperation.WOOCOMMERCE_UCP_SETTINGS_REQUEST) return;
  const iframe = document.getElementById("clarity-embed-iframe");
  if (event.origin !== TRUSTED_CLARITY_ORIGIN || !iframe || !event.source || event.source !== iframe.contentWindow) return;

  const respond = (success, data, code, outcomeUnknown = false) => {
    event.source.postMessage(
      {
        type: "WOOCOMMERCE_UCP_SETTINGS_RESPONSE",
        requestId: request.requestId,
        success,
        data,
        error: success ? null : { code, message: "The UCP settings request could not be completed.", outcomeUnknown },
      },
      TRUSTED_CLARITY_ORIGIN,
    );
  };
  const rejectResponse = (json, fallbackCode) => {
    const code = typeof json?.data?.code === "string" ? json.data.code : fallbackCode;
    const rejected = json?.success === false &&
      ["invalid_nonce", "permission_denied", "store_not_connected", "invalid_request", "project_mismatch"].includes(code);
    respond(false, null, code, !rejected);
  };
  const fields = ["operation", "requestId", "ucpOperation", "projectId", "enabled", "feature"];
  const hasFeature = Object.prototype.hasOwnProperty.call(request, "feature");
  if (
    typeof request.requestId !== "string" || !/^[a-zA-Z0-9-]{1,100}$/.test(request.requestId) ||
    typeof request.projectId !== "string" || !/^[a-zA-Z0-9]+$/.test(request.projectId) ||
    !["get", "set"].includes(request.ucpOperation) ||
    Object.keys(request).some((key) => !fields.includes(key)) ||
    (hasFeature && (typeof request.feature !== "string" || !UCP_SETTINGS_FEATURES.includes(request.feature))) ||
    (request.ucpOperation === "set" ? typeof request.enabled !== "boolean" : "enabled" in request)
  ) {
    respond(false, null, "invalid_request");
    return;
  }
  const nonce = window.clarityBrandAgentConfig?.ucpNonce;
  if (!nonce || ucpSettingsInFlight) {
    respond(false, null, nonce ? "request_in_progress" : "permission_denied");
    return;
  }
  const data = {
    action: "brandagent_ucp_settings",
    nonce,
    ucpOperation: request.ucpOperation,
    projectId: request.projectId,
  };
  if (hasFeature) data.feature = request.feature;
  if (request.ucpOperation === "set") data.enabled = request.enabled ? "true" : "false";
  ucpSettingsInFlight = true;
  jQuery.ajax({ method: "POST", url: ajaxurl, data, dataType: "json", timeout: 20000 })
    .done((json) => {
      ucpSettingsInFlight = false;
      if (
        json?.success === true && json.data?.projectId === request.projectId &&
        typeof json.data.enabled === "boolean" &&
        (request.ucpOperation === "get" || json.data.enabled === request.enabled) &&
        (!hasFeature ? !("feature" in json.data) : json.data.feature === request.feature)
      ) {
        const responseData = { projectId: json.data.projectId, enabled: json.data.enabled };
        if (hasFeature) responseData.feature = json.data.feature;
        respond(true, responseData);
      } else {
        rejectResponse(json, "invalid_response");
      }
    })
    .fail((xhr) => {
      ucpSettingsInFlight = false;
      rejectResponse(xhr?.responseJSON, "request_failed");
    });
};

window.addEventListener("message", brandAgentUcpSettingsCallback, false);

let aiConnectionLinkInFlight = false;

const brandAgentAiConnectionLinkCallback = (event) => {
  const request = event.data;
  if (!request || typeof request !== "object" || Array.isArray(request) ||
    request.operation !== MessageOperation.WOOCOMMERCE_AI_CONNECTION_LINK_REQUEST) return;
  const iframe = document.getElementById("clarity-embed-iframe");
  // Unlike legacy listeners, the negotiated link bridge requires the PHP-injected origin.
  if (!window.clarityBrandAgentConfig?.trustedOrigin || event.origin !== TRUSTED_CLARITY_ORIGIN ||
    !iframe || !event.source || event.source !== iframe.contentWindow) return;

  const respond = (success, endpoint, code, status = null) => {
    event.source.postMessage({
      type: "WOOCOMMERCE_AI_CONNECTION_LINK_RESPONSE",
      operation: MessageOperation.WOOCOMMERCE_AI_CONNECTION_LINK_REQUEST,
      requestId: request.requestId,
      projectId: request.projectId,
      aiConnectionOperation: request.aiConnectionOperation,
      feature: request.feature,
      success,
      data: success ? { endpoint } : null,
      error: success ? null : { code, status, message: "The published AI connection link could not be read." },
    }, TRUSTED_CLARITY_ORIGIN);
  };
  const fields = ["operation", "requestId", "projectId", "aiConnectionOperation", "feature"];
  if (Object.keys(request).length !== fields.length || Object.keys(request).some((key) => !fields.includes(key)) ||
    typeof request.requestId !== "string" || !/^[a-zA-Z0-9-]{1,100}$/.test(request.requestId) ||
    typeof request.projectId !== "string" || !/^[a-zA-Z0-9]+$/.test(request.projectId) ||
    request.aiConnectionOperation !== "get" || request.feature !== "ucpProfilePublication") {
    respond(false, null, "invalid_request", 400);
    return;
  }
  if (request.projectId !== window.clarityBrandAgentConfig?.projectId) {
    respond(false, null, "project_mismatch", 409);
    return;
  }
  const nonce = window.clarityBrandAgentConfig?.aiConnectionLinkNonce;
  if (!nonce || aiConnectionLinkInFlight) {
    respond(false, null, nonce ? "request_in_progress" : "permission_denied", nonce ? 409 : 403);
    return;
  }
  const rejectResponse = (json, fallbackCode, status) => {
    const codes = ["invalid_nonce", "permission_denied", "store_not_connected", "invalid_request",
      "project_mismatch", "upstream_failed", "invalid_response", "configuration_error"];
    const code = json?.success === false && codes.includes(json?.data?.code) ? json.data.code : fallbackCode;
    respond(false, null, code, Number.isInteger(status) && status >= 400 && status <= 599 ? status : null);
  };
  aiConnectionLinkInFlight = true;
  jQuery.ajax({
    method: "POST", url: ajaxurl, dataType: "json", timeout: 20000,
    data: { action: "brandagent_ai_connection_link", nonce, requestId: request.requestId,
      projectId: request.projectId, aiConnectionOperation: "get", feature: "ucpProfilePublication" },
  })
    .done((json) => {
      aiConnectionLinkInFlight = false;
      const data = json?.data;
      const endpointBytes = typeof data?.endpoint === "string" ? brandAgentUtf8ByteLength(data.endpoint) : null;
      if (request.projectId !== window.clarityBrandAgentConfig?.projectId) {
        respond(false, null, "project_mismatch", 409);
        return;
      }
      if (json?.success === true && data && Object.keys(data).length === 5 &&
        data.requestId === request.requestId && data.projectId === request.projectId &&
        data.aiConnectionOperation === "get" && data.feature === request.feature &&
        typeof data.endpoint === "string" && data.endpoint.startsWith("https://") &&
        endpointBytes !== null && endpointBytes > 0 && endpointBytes <= 2048 &&
        !/[^\x21-\x7e]/.test(data.endpoint) && !data.endpoint.includes("\\")) {
        try {
          const endpoint = new URL(data.endpoint);
          if (endpoint.protocol === "https:" && endpoint.hostname && !endpoint.username && !endpoint.password &&
            !data.endpoint.includes("#") && !data.endpoint.includes("?")) {
            respond(true, data.endpoint);
            return;
          }
        } catch {
          // Malformed successful responses are explicit failures, not absent links.
        }
      }
      rejectResponse(json, "invalid_response", 502);
    })
    .fail((xhr) => {
      aiConnectionLinkInFlight = false;
      rejectResponse(xhr?.responseJSON, "request_failed", xhr?.status);
    });
};

window.addEventListener("message", brandAgentAiConnectionLinkCallback, false);
