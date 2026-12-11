'use strict';

const SQL_INJECTION = /'\s*(?:or|and)\s+(?:['"(\d]|true\b)|\bunion\b[\s\S]{0,40}\bselect\b|\bselect\b[\s\S]{1,60}\bfrom\b|--(?:\s|$)|;\s*(?:drop|insert|update|delete)\b/i;
const NOSQL_INJECTION = /(?:\$\s*(?:ne|gt|gte|lt|lte|where|regex|in|nin|or|and|exists)\b|(?:^|[?&\s])[\w.-]+\[\$(?:ne|gt|gte|lt|lte|where|regex)\])/i;

function hasInjectionPayload(...values) {
  const pending = [...values];
  while (pending.length) {
    const value = pending.pop();
    if (typeof value === 'string') {
      if (SQL_INJECTION.test(value) || NOSQL_INJECTION.test(value)) return true;
      continue;
    }
    if (!value || typeof value !== 'object') continue;
    for (const [key, child] of Object.entries(value)) {
      if (/^\$(?:ne|gt|gte|lt|lte|where|regex|in|nin|or|and|exists)$/i.test(key) ||
          NOSQL_INJECTION.test(key)) return true;
      pending.push(child);
    }
  }
  return false;
}

module.exports = { hasInjectionPayload };
