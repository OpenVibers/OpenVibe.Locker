'use strict';

const legacy = require('../public/.well-known/agent.json');

const descriptor = {
    id: 'locker',
    name: legacy.name,
    home: legacy.url,
    purpose: legacy.description,
    docs: legacy.documentation,
    openapi: legacy.openapi,
    api: '/api/v1/files',
    policy: {
        auth: ['bearer', 'none'],
        rateLimit: 'No Locker-specific request rate is published. File quotas and Send download limits are separate.',
    },
};

module.exports = { descriptor, legacy };
