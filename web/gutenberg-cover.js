'use strict';

function coverUrlFor(item) {
  if (typeof item.coverUrl === 'string' && item.coverUrl) return item.coverUrl;
  const gutenbergId = typeof item.source === 'string'
    ? item.source.match(/https:\/\/www\.gutenberg\.org\/ebooks\/(\d+)(?:\b|$)/)?.[1]
    : null;
  return gutenbergId
    ? `https://www.gutenberg.org/cache/epub/${gutenbergId}/pg${gutenbergId}.cover.medium.jpg`
    : '';
}

module.exports = { coverUrlFor };
