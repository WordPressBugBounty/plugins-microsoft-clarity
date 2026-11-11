const MessageOperation = {
  PROJECT_ID_CHANGE: 1,
  REDIRECT: 2,
  AGENT_ENABLED_CHANGE: 4,
  WORDPRESS_CONNECT: 8,
  WORDPRESS_CONNECTOR_REQUEST: 16,
  WOOCOMMERCE_UCP_SETTINGS_REQUEST: 32,
};

const CONNECTOR_OPERATIONS = {
  status: true,
  connect: true,
  validate_api_key: true,
  submit_api_key: true,
  apply_configuration: true,
  apply_default_configuration: true,
  reauthorize: true,
  sync: true,
  disconnect: true,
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
      if (nextCodeUnit < 0xdc00 || nextCodeUnit > 0xdfff) {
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
  const bytes = typeof value === "string" ? brandAgentUtf8ByteLength(value) : null;
  return (
    bytes !== null &&
    value.length > 0 &&
    value.length <= CONNECTOR_MAXIMUM_DISPLAY_NAME_LENGTH &&
    value.trim() === value &&
    !/[\x00-\x1F\x7F]/.test(value)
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
  const hasReplacePendingAuthorization = Object.prototype.hasOwnProperty.call(
    postedMessage,
    "replacePendingAuthorization",
  );
  const replacePendingAuthorization = postedMessage.replacePendingAuthorization === true;
  const hasExpectedAuthorizationVersion = Object.prototype.hasOwnProperty.call(
    postedMessage,
    "expectedAuthorizationVersion",
  );
  const expectedAuthorizationVersion = postedMessage.expectedAuthorizationVersion;
  const hasApiKey = Object.prototype.hasOwnProperty.call(postedMessage, "apiKey");
  const hasDurationMinutes = Object.prototype.hasOwnProperty.call(postedMessage, "durationMinutes");
  const hasConfiguration = Object.prototype.hasOwnProperty.call(postedMessage, "configuration");
  const isApiKeyValidation = operation === "validate_api_key";
  const isApiKeySubmission = operation === "submit_api_key";
  const isConfigurationApplication = operation === "apply_configuration";
  const isApiKeyOperation = isApiKeyValidation || isApiKeySubmission;
  const isDefaultConfiguration = operation === "apply_default_configuration";
  const apiKey = postedMessage.apiKey;
  const apiKeyBytes = typeof apiKey === "string" ? brandAgentUtf8ByteLength(apiKey) : null;
  const durationMinutes = postedMessage.durationMinutes;
  const configuration = isApiKeySubmission || isConfigurationApplication
    ? brandAgentParseApiKeyConfiguration(postedMessage.configuration)
    : null;
  const hasLegacyDuration =
    Number.isInteger(durationMinutes) && durationMinutes >= 1 && durationMinutes <= 1440;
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

  if (!requestId || !CONNECTOR_OPERATIONS[operation] || !nonce) {
    respond(false, null, { code: "invalid_request", message: "Invalid connector request." });
    return;
  }

  const validApiKey =
    isApiKeyOperation &&
    providerId === "housecallpro" &&
    typeof apiKey === "string" &&
    apiKeyBytes !== null &&
    apiKeyBytes <= 4096 &&
    apiKey.trim().length > 0 &&
    !/[\x00-\x1F\x7F]/.test(apiKey);
  const validApiKeySubmission =
    validApiKey &&
    isApiKeySubmission &&
    ((hasConfiguration && configuration !== null && !hasDurationMinutes) ||
      (!hasConfiguration && hasLegacyDuration));
  if (
    (isApiKeyValidation && (!validApiKey || hasDurationMinutes)) ||
    (isApiKeySubmission && !validApiKeySubmission) ||
    (isConfigurationApplication &&
      (providerId !== "housecallpro" ||
        hasApiKey ||
        hasDurationMinutes ||
        !hasConfiguration ||
        configuration === null)) ||
    (!isApiKeyOperation && hasApiKey) ||
    (!isApiKeySubmission && !isConfigurationApplication && hasConfiguration) ||
    (!isApiKeyOperation && !isDefaultConfiguration && hasDurationMinutes) ||
    (isDefaultConfiguration &&
      (providerId !== "housecallpro" ||
        !Number.isInteger(durationMinutes) ||
        durationMinutes < 1 ||
        durationMinutes > 1440))
  ) {
    respond(false, null, { code: "invalid_request", message: "Invalid connector request." });
    return;
  }

  const hasPendingReplacementFields =
    hasReplacePendingAuthorization || hasExpectedAuthorizationVersion;
  const validReplacePendingAuthorization =
    !hasReplacePendingAuthorization || typeof postedMessage.replacePendingAuthorization === "boolean";
  const validPendingReplacement =
    (operation === "reauthorize" || isApiKeySubmission) &&
    replacePendingAuthorization &&
    Number.isInteger(expectedAuthorizationVersion) &&
    expectedAuthorizationVersion > 0 &&
    expectedAuthorizationVersion <= 2147483647;
  const pendingReplacementAllowed = operation === "reauthorize" || isApiKeySubmission;
  if (
    hasPendingReplacementFields &&
      (!pendingReplacementAllowed ||
        !validReplacePendingAuthorization ||
        (replacePendingAuthorization ? !validPendingReplacement : hasExpectedAuthorizationVersion))
  ) {
    respond(false, null, { code: "invalid_request", message: "Invalid connector request." });
    return;
  }

  const requestData = {
    action: "brandagent_connectors",
    nonce: nonce,
    operation: operation,
    providerId: providerId,
  };
  if (validPendingReplacement) {
    requestData.replacePendingAuthorization = true;
    requestData.expectedAuthorizationVersion = expectedAuthorizationVersion;
  }
  if (isApiKeyOperation) {
    requestData.apiKey = apiKey;
  }
  if (isApiKeySubmission || isConfigurationApplication) {
    if (configuration !== null) {
      requestData.configuration = configuration;
    } else if (isApiKeySubmission) {
      requestData.durationMinutes = durationMinutes;
    }
  } else if (isDefaultConfiguration) {
    requestData.durationMinutes = durationMinutes;
  }

  jQuery
    .ajax({
      method: "POST",
      url: ajaxurl,
      data: requestData,
      dataType: "json",
    })
    .done(function (json) {
      if (json && json.success) {
        respond(true, json.data, null);
        return;
      }
      const message =
        (json && json.data && json.data.message) || "The connector request failed.";
      const code = (json && json.data && json.data.code) || "connector_request_failed";
      respond(false, null, {
        code: code,
        message: message,
        connector: (json && json.data && json.data.connector) || null,
      });
    })
    .fail(function (xhr) {
      const payload = xhr && xhr.responseJSON && xhr.responseJSON.data;
      respond(false, null, {
        code: (payload && payload.code) || "connector_request_failed",
        message: (payload && payload.message) || "The connector request failed.",
        connector: (payload && payload.connector) || null,
      });
    });
};

window.addEventListener("message", brandAgentConnectorCallback, false);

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
  const fields = ["operation", "requestId", "ucpOperation", "projectId", "enabled"];
  if (
    typeof request.requestId !== "string" || !/^[a-zA-Z0-9-]{1,100}$/.test(request.requestId) ||
    typeof request.projectId !== "string" || !/^[a-zA-Z0-9]+$/.test(request.projectId) ||
    !["get", "set"].includes(request.ucpOperation) ||
    Object.keys(request).some((key) => !fields.includes(key)) ||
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
  if (request.ucpOperation === "set") data.enabled = request.enabled ? "true" : "false";
  ucpSettingsInFlight = true;
  jQuery.ajax({ method: "POST", url: ajaxurl, data, dataType: "json", timeout: 20000 })
    .done((json) => {
      ucpSettingsInFlight = false;
      if (
        json?.success === true && json.data?.projectId === request.projectId &&
        typeof json.data.enabled === "boolean" &&
        (request.ucpOperation === "get" || json.data.enabled === request.enabled)
      ) {
        respond(true, { projectId: json.data.projectId, enabled: json.data.enabled });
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
