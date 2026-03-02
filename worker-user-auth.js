/**
 * Cloudflare Worker - DHIS2 Proxy with User-Provided Credentials
 *
 * This version allows ANY user to connect to THEIR OWN DHIS2 instance
 * by providing credentials in request headers.
 *
 * Security Features:
 * - Only whitelisted DHIS2 API endpoints are allowed
 * - HTTPS enforcement for DHIS2 URLs (credentials never sent over HTTP)
 * - Rate limiting per IP address
 * - No credential logging or storage
 *
 * Setup:
 * 1. Go to Cloudflare Dashboard > Workers & Pages
 * 2. Create a new Worker
 * 3. Paste this code
 * 4. Deploy (no environment variables needed!)
 */

// ============================================================================
// RATE LIMITING (in-memory, resets on worker restart)
// ============================================================================
const rateLimitMap = new Map();
const RATE_LIMIT_WINDOW_MS = 60000; // 1 minute
const RATE_LIMIT_MAX_REQUESTS = 100; // max requests per minute per IP

function checkRateLimit(ip) {
  const now = Date.now();
  const record = rateLimitMap.get(ip);

  if (!record || now - record.windowStart > RATE_LIMIT_WINDOW_MS) {
    rateLimitMap.set(ip, { windowStart: now, count: 1 });
    return { allowed: true, remaining: RATE_LIMIT_MAX_REQUESTS - 1 };
  }

  if (record.count >= RATE_LIMIT_MAX_REQUESTS) {
    return { allowed: false, remaining: 0, retryAfter: Math.ceil((record.windowStart + RATE_LIMIT_WINDOW_MS - now) / 1000) };
  }

  record.count++;
  return { allowed: true, remaining: RATE_LIMIT_MAX_REQUESTS - record.count };
}

// ============================================================================
// DHIS2 API ENDPOINT WHITELIST (Versions 2.38 - 2.43)
// Comprehensive list of all DHIS2 API base resources
// Nested/child endpoints are AUTOMATICALLY allowed (e.g., analytics/* is allowed if 'analytics' is listed)
// ============================================================================
const ALLOWED_DHIS2_RESOURCES = new Set([
  // ──────────────────────────────────────────────────────────────────────────
  // SYSTEM & CONFIGURATION
  // ──────────────────────────────────────────────────────────────────────────
  'system',              // /system/info, /system/ping, /system/id, /system/uid, etc.
  'systemSettings',
  'userSettings',
  'configuration',
  'staticContent',
  'icons',
  'locales',             // /locales/ui, /locales/db, /locales/dbLocales

  // ──────────────────────────────────────────────────────────────────────────
  // SCHEMAS & METADATA INTROSPECTION
  // ──────────────────────────────────────────────────────────────────────────
  'schemas',             // /schemas/{schemaName}
  'metadata',
  'metadataVersion',
  'metadataVersions',
  'identifiableObjects',
  'maintenance',

  // ──────────────────────────────────────────────────────────────────────────
  // USERS & AUTHENTICATION
  // ──────────────────────────────────────────────────────────────────────────
  'me',                  // /me, /me/dashboard, /me/dataApprovalLevels, etc.
  'users',
  'userCredentials',
  'userRoles',
  'userGroups',
  'userAuthorityGroups',
  'userLookup',
  'currentUser',
  'authorities',
  'oAuth2Clients',
  'apiTokens',
  'account',

  // ──────────────────────────────────────────────────────────────────────────
  // ORGANISATION UNITS
  // ──────────────────────────────────────────────────────────────────────────
  'organisationUnits',
  'organisationUnitGroups',
  'organisationUnitGroupSets',
  'organisationUnitLevels',
  'orgUnits',            // Alias
  'orgUnitProfile',
  'filledOrganisationUnitLevels',

  // ──────────────────────────────────────────────────────────────────────────
  // DATA ELEMENTS
  // ──────────────────────────────────────────────────────────────────────────
  'dataElements',
  'dataElementGroups',
  'dataElementGroupSets',
  'dataElementOperands',
  'dataElementDimensions',

  // ──────────────────────────────────────────────────────────────────────────
  // DATASETS & DATA ENTRY
  // ──────────────────────────────────────────────────────────────────────────
  'dataSets',
  'dataSetNotificationTemplates',
  'sections',
  'dataValues',
  'dataValueSets',
  'dataValueSetStore',
  'completeDataSetRegistrations',
  'dataEntryForms',
  'minMaxDataElements',
  'lockExceptions',
  'dataSetCompleteness',
  'forms',
  'dataInputPeriods',

  // ──────────────────────────────────────────────────────────────────────────
  // CATEGORIES & DISAGGREGATION
  // ──────────────────────────────────────────────────────────────────────────
  'categories',
  'categoryOptions',
  'categoryCombos',
  'categoryOptionCombos',
  'categoryOptionGroups',
  'categoryOptionGroupSets',
  'dataElementCategoryOptions',

  // ──────────────────────────────────────────────────────────────────────────
  // INDICATORS (AGGREGATE)
  // ──────────────────────────────────────────────────────────────────────────
  'indicators',
  'indicatorGroups',
  'indicatorGroupSets',
  'indicatorTypes',
  'expressionDimensionItems',

  // ──────────────────────────────────────────────────────────────────────────
  // PROGRAMS (TRACKER METADATA)
  // ──────────────────────────────────────────────────────────────────────────
  'programs',
  'programSections',
  'programStages',
  'programStageSections',
  'programStageDataElements',
  'programStageWorkingLists',
  'programDataElements',
  'programTrackedEntityAttributes',
  'programNotificationTemplates',
  'programRules',
  'programRuleActions',
  'programRuleVariables',
  'programIndicators',
  'programIndicatorGroups',
  'programOwnershipHistory',
  'programDimensions',

  // ──────────────────────────────────────────────────────────────────────────
  // TRACKED ENTITIES
  // ──────────────────────────────────────────────────────────────────────────
  'trackedEntityTypes',
  'trackedEntityAttributes',
  'trackedEntityAttributeGroups',
  'trackedEntityAttributeValues',
  'trackedEntityInstances',
  'trackedEntityInstanceFilters',
  'trackedEntities',
  'trackedEntityProgramOwners',
  'trackedEntityTypeAttributes',

  // ──────────────────────────────────────────────────────────────────────────
  // EVENTS & ENROLLMENTS (TRACKER DATA)
  // ──────────────────────────────────────────────────────────────────────────
  'events',
  'enrollments',
  'relationships',
  'relationshipTypes',
  'tracker',             // /tracker/trackedEntities, /tracker/events, /tracker/enrollments, etc.

  // ──────────────────────────────────────────────────────────────────────────
  // ANALYTICS
  // ──────────────────────────────────────────────────────────────────────────
  'analytics',           // /analytics/*, /analytics/events/*, /analytics/enrollments/*, etc.
  'analyticsTableHooks',
  'resourceTables',

  // ──────────────────────────────────────────────────────────────────────────
  // VISUALIZATIONS & CHARTS
  // ──────────────────────────────────────────────────────────────────────────
  'visualizations',
  'charts',
  'reportTables',
  'eventReports',
  'eventCharts',
  'eventVisualizations',
  'lineListings',

  // ──────────────────────────────────────────────────────────────────────────
  // MAPS & GIS
  // ──────────────────────────────────────────────────────────────────────────
  'maps',
  'mapViews',
  'externalMapLayers',
  'geoFeatures',
  'organisationUnitProfile',

  // ──────────────────────────────────────────────────────────────────────────
  // DASHBOARDS & LAYOUT
  // ──────────────────────────────────────────────────────────────────────────
  'dashboards',
  'dashboardItems',
  'layout',

  // ──────────────────────────────────────────────────────────────────────────
  // REPORTS & DOCUMENTS
  // ──────────────────────────────────────────────────────────────────────────
  'reports',
  'reportingRates',
  'documents',
  'sqlViews',
  'reportingRateSummary',
  'dataSetReportAsHtml',
  'dataStatistics',

  // ──────────────────────────────────────────────────────────────────────────
  // VALIDATION & DATA QUALITY
  // ──────────────────────────────────────────────────────────────────────────
  'validationRules',
  'validationRuleGroups',
  'validationResults',
  'validationResultsNotifications',
  'dataIntegrity',
  'audits',              // /audits/dataValue, /audits/trackedEntityDataValue, etc.
  'outliers',

  // ──────────────────────────────────────────────────────────────────────────
  // PREDICTORS & SCHEDULING
  // ──────────────────────────────────────────────────────────────────────────
  'predictors',
  'predictorGroups',
  'jobConfigurations',
  'scheduling',
  'scheduler',

  // ──────────────────────────────────────────────────────────────────────────
  // DATA APPROVAL
  // ──────────────────────────────────────────────────────────────────────────
  'dataApproval',
  'dataApprovals',
  'dataApprovalLevels',
  'dataApprovalWorkflows',
  'dataApprovalAudits',
  'dataApprovalStatuses',

  // ──────────────────────────────────────────────────────────────────────────
  // MESSAGING & NOTIFICATIONS
  // ──────────────────────────────────────────────────────────────────────────
  'messageConversations',
  'messages',
  'interpretations',
  'pushAnalysis',
  'smsCommands',
  'smsGateways',
  'smsInbound',
  'smsOutbound',

  // ──────────────────────────────────────────────────────────────────────────
  // FILE RESOURCES & DATA STORE
  // ──────────────────────────────────────────────────────────────────────────
  'fileResources',
  'externalFileResources',
  'dataStore',           // /dataStore/{namespace}/{key}
  'userDataStore',       // /userDataStore/{namespace}/{key}

  // ──────────────────────────────────────────────────────────────────────────
  // OPTIONS & ATTRIBUTES
  // ──────────────────────────────────────────────────────────────────────────
  'optionSets',
  'options',
  'optionGroups',
  'optionGroupSets',
  'attributes',
  'attributeValues',
  'constants',

  // ──────────────────────────────────────────────────────────────────────────
  // LEGENDS & STYLING
  // ──────────────────────────────────────────────────────────────────────────
  'legends',
  'legendSets',
  'colorSets',
  'colors',

  // ──────────────────────────────────────────────────────────────────────────
  // PERIODS & TIME
  // ──────────────────────────────────────────────────────────────────────────
  'periodTypes',
  'relativePeriods',

  // ──────────────────────────────────────────────────────────────────────────
  // DIMENSIONS
  // ──────────────────────────────────────────────────────────────────────────
  'dimensions',
  'dataItems',
  'dataDimensions',

  // ──────────────────────────────────────────────────────────────────────────
  // SHARING & ACCESS
  // ──────────────────────────────────────────────────────────────────────────
  'sharing',             // /sharing, /sharing/search

  // ──────────────────────────────────────────────────────────────────────────
  // TRANSLATIONS & I18N
  // ──────────────────────────────────────────────────────────────────────────
  'translations',
  'i18n',

  // ──────────────────────────────────────────────────────────────────────────
  // APPS
  // ──────────────────────────────────────────────────────────────────────────
  'apps',
  'appHub',

  // ──────────────────────────────────────────────────────────────────────────
  // DATA EXCHANGE
  // ──────────────────────────────────────────────────────────────────────────
  'aggregateDataExchanges',

  // ──────────────────────────────────────────────────────────────────────────
  // API UTILITIES
  // ──────────────────────────────────────────────────────────────────────────
  'expressions',         // /expressions/description, /expressions/validate
  'minMaxValues',
  'split',
  'merge',

  // ──────────────────────────────────────────────────────────────────────────
  // FAVORITES & SUBSCRIPTIONS
  // ──────────────────────────────────────────────────────────────────────────
  'favorites',
  'subscriptions',
]);

/**
 * Validates if the endpoint is a whitelisted DHIS2 API resource
 * Automatically allows nested/child endpoints if the parent resource is whitelisted
 * e.g., if 'analytics' is allowed, then 'analytics/events/query' is also allowed
 *
 * @param {string} endpoint - The API endpoint (e.g., /api/dataElements or /api/dataElements/abc123)
 * @returns {{ valid: boolean, resource?: string, reason?: string }}
 */
function validateEndpoint(endpoint) {
  // Remove leading slash and common suffixes
  let cleanPath = endpoint.replace(/^\//, '').replace(/\.(json|xml|csv|html|pdf|xls)$/, '');

  // Handle versioned API paths (e.g., /api/41/dataElements -> /api/dataElements)
  cleanPath = cleanPath.replace(/^api\/\d+\//, 'api/');

  // Must start with 'api/'
  if (!cleanPath.startsWith('api/')) {
    return { valid: false, reason: 'Endpoint must start with /api/' };
  }

  // Extract the resource path after 'api/'
  const resourcePath = cleanPath.substring(4); // Remove 'api/'

  if (!resourcePath) {
    return { valid: false, reason: 'No resource specified' };
  }

  // Split by '/' to get resource parts
  const parts = resourcePath.split('/').filter(p => p);

  if (parts.length === 0) {
    return { valid: false, reason: 'No resource specified' };
  }

  // Check if the base resource (first part) is whitelisted
  // This automatically allows all nested/child endpoints
  const baseResource = parts[0];

  if (ALLOWED_DHIS2_RESOURCES.has(baseResource)) {
    return { valid: true, resource: baseResource };
  }

  return {
    valid: false,
    reason: `Resource '${baseResource}' is not whitelisted`
  };
}

// ============================================================================
// ALLOWED ORIGINS (for CORS)
// ============================================================================
const ALLOWED_ORIGINS = new Set([
  'https://dhis2-audit.bluesquare.org',
  'http://localhost:5173',
  'http://localhost:3000',
]);

export default {
  async fetch(request, env) {
    // Get the request origin and check if it's allowed
    const requestOrigin = request.headers.get('Origin');
    const allowedOrigin = ALLOWED_ORIGINS.has(requestOrigin) ? requestOrigin : null;

    // CORS headers for browser requests
    const corsHeaders = {
      'Access-Control-Allow-Origin': allowedOrigin || 'https://dhis2-audit.bluesquare.org',
      'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-DHIS2-URL, X-DHIS2-Username, X-DHIS2-Password, X-DHIS2-Endpoint',
      'Access-Control-Max-Age': '86400',
      'Vary': 'Origin', // Important: tells browsers the response varies based on Origin
    };

    // Handle preflight OPTIONS request
    if (request.method === 'OPTIONS') {
      return new Response(null, { headers: corsHeaders });
    }

    // Reject requests from non-allowed origins
    if (!allowedOrigin) {
      return new Response(JSON.stringify({
        error: 'Origin not allowed',
        hint: 'This proxy only accepts requests from authorized domains'
      }), {
        status: 403,
        headers: { 'Content-Type': 'application/json' }
      });
    }

    // ──────────────────────────────────────────────────────────────────────────
    // RATE LIMITING
    // ──────────────────────────────────────────────────────────────────────────
    const clientIP = request.headers.get('CF-Connecting-IP') || 'unknown';
    const rateLimit = checkRateLimit(clientIP);

    if (!rateLimit.allowed) {
      return new Response(JSON.stringify({
        error: 'Rate limit exceeded',
        retryAfter: rateLimit.retryAfter,
        hint: `Too many requests. Please wait ${rateLimit.retryAfter} seconds.`
      }), {
        status: 429,
        headers: {
          ...corsHeaders,
          'Content-Type': 'application/json',
          'Retry-After': String(rateLimit.retryAfter)
        }
      });
    }

    try {
      // Get DHIS2 configuration from request headers
      const dhis2Url = request.headers.get('X-DHIS2-URL');
      const username = request.headers.get('X-DHIS2-Username');
      const password = request.headers.get('X-DHIS2-Password');
      const endpoint = request.headers.get('X-DHIS2-Endpoint');

      // ──────────────────────────────────────────────────────────────────────────
      // VALIDATE DHIS2 URL
      // ──────────────────────────────────────────────────────────────────────────
      if (!dhis2Url) {
        return new Response(JSON.stringify({
          error: 'Missing X-DHIS2-URL header',
          hint: 'Provide your DHIS2 instance URL (e.g., https://your-instance.dhis2.org)'
        }), {
          status: 400,
          headers: { ...corsHeaders, 'Content-Type': 'application/json' }
        });
      }

      // SECURITY: Enforce HTTPS to protect credentials in transit
      if (!dhis2Url.startsWith('https://')) {
        return new Response(JSON.stringify({
          error: 'HTTPS required',
          hint: 'DHIS2 URL must use HTTPS to protect your credentials. Change http:// to https://'
        }), {
          status: 400,
          headers: { ...corsHeaders, 'Content-Type': 'application/json' }
        });
      }

      // SECURITY: Validate URL format to prevent injection
      let parsedUrl;
      try {
        parsedUrl = new URL(dhis2Url);
        if (parsedUrl.protocol !== 'https:') {
          throw new Error('Not HTTPS');
        }
      } catch {
        return new Response(JSON.stringify({
          error: 'Invalid DHIS2 URL',
          hint: 'Provide a valid HTTPS URL (e.g., https://your-instance.dhis2.org)'
        }), {
          status: 400,
          headers: { ...corsHeaders, 'Content-Type': 'application/json' }
        });
      }

      // ──────────────────────────────────────────────────────────────────────────
      // VALIDATE ENDPOINT
      // ──────────────────────────────────────────────────────────────────────────
      if (!endpoint) {
        return new Response(JSON.stringify({
          error: 'Missing X-DHIS2-Endpoint header',
          hint: 'Provide the API endpoint (e.g., /api/me or /api/indicators)'
        }), {
          status: 400,
          headers: { ...corsHeaders, 'Content-Type': 'application/json' }
        });
      }

      // SECURITY: Endpoint must be a relative path, not a full URL (prevents redirect attacks)
      if (endpoint.startsWith('http://') || endpoint.startsWith('https://')) {
        return new Response(JSON.stringify({
          error: 'Invalid endpoint format',
          hint: 'Endpoint must be a relative path (e.g., /api/me), not a full URL'
        }), {
          status: 400,
          headers: { ...corsHeaders, 'Content-Type': 'application/json' }
        });
      }

      // Validate endpoint against whitelist
      const endpointPath = endpoint.split('?')[0];
      const validation = validateEndpoint(endpointPath);

      if (!validation.valid) {
        return new Response(JSON.stringify({
          error: 'Endpoint not allowed',
          reason: validation.reason,
          requestedEndpoint: endpointPath,
          hint: 'Only whitelisted DHIS2 API resources are permitted through this proxy'
        }), {
          status: 403,
          headers: { ...corsHeaders, 'Content-Type': 'application/json' }
        });
      }

      // ──────────────────────────────────────────────────────────────────────────
      // BUILD REQUEST TO DHIS2
      // ──────────────────────────────────────────────────────────────────────────
      const cleanEndpoint = endpoint.startsWith('/') ? endpoint : '/' + endpoint;
      // Preserve the base path from DHIS2 URL (e.g., /dev in play.im.dhis2.org/dev)
      const basePath = parsedUrl.pathname.replace(/\/$/, ''); // Remove trailing slash if any
      const dhis2FullUrl = `${parsedUrl.origin}${basePath}${cleanEndpoint}`;

      const dhis2Headers = {
        'Accept': 'application/json',
        'Content-Type': 'application/json',
      };

      // Add authentication if provided
      if (username && password) {
        dhis2Headers['Authorization'] = 'Basic ' + btoa(`${username}:${password}`);
      }

      // Copy original request body if present
      let body = null;
      if (request.method !== 'GET' && request.method !== 'HEAD') {
        body = await request.text();
      }

      // Make request to DHIS2
      const dhis2Response = await fetch(dhis2FullUrl, {
        method: request.method,
        headers: dhis2Headers,
        body: body,
      });

      // Get response body
      const responseBody = await dhis2Response.text();

      // Return response with CORS headers
      return new Response(responseBody, {
        status: dhis2Response.status,
        statusText: dhis2Response.statusText,
        headers: {
          ...corsHeaders,
          'Content-Type': dhis2Response.headers.get('Content-Type') || 'application/json',
          'X-RateLimit-Remaining': String(rateLimit.remaining),
        }
      });

    } catch (error) {
      // SECURITY: Never expose stack traces in production
      return new Response(JSON.stringify({
        error: 'Request failed',
        hint: 'Check that your DHIS2 URL is correct and accessible'
      }), {
        status: 500,
        headers: { ...corsHeaders, 'Content-Type': 'application/json' }
      });
    }
  }
};
