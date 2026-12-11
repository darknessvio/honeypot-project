'use strict';

const sections = [
  {
    slug: 'cybersecurity',
    name: 'Cybersecurity',
    blurb: 'Field notes on web security, incident response, and responsible observation.',
    order: 1,
  },
  {
    slug: 'classic-manuscripts',
    name: 'Classic Manuscripts',
    blurb: 'Public-domain literature, preserved with editorial context and source notes.',
    order: 2,
  },
  {
    slug: 'linux-docs',
    name: 'Linux Documentation',
    blurb: 'Practical references for systems, filesystems, and careful operations.',
    order: 3,
  },
  {
    slug: 'research-papers',
    name: 'Research Papers',
    blurb: 'Original papers on archives, telemetry, and dependable systems.',
    order: 4,
  },
];

const collections = [
  {
    slug: 'ciphers-and-secret-writing',
    name: 'Ciphers and Secret Writing',
    description: 'Codes, cryptograms, and the methods readers use to uncover concealed meaning.',
    itemSlugs: [
      'the-adventure-of-the-dancing-men',
      'the-gold-bug',
      'the-purloined-letter',
      'a-few-words-on-secret-writing',
      'journey-to-the-centre-of-the-earth',
    ],
  },
  {
    slug: 'deception-and-decoys',
    name: 'Deception and Decoys',
    description: 'Stories and strategies shaped by concealment, misdirection, and calculated appearances.',
    itemSlugs: ['the-purloined-letter', 'the-art-of-war', 'the-aeneid-book-ii'],
  },
  {
    slug: 'gothic-archives',
    name: 'Gothic Archives',
    description: 'Gothic works that make documents, testimony, and memory part of the story.',
    itemSlugs: ['frankenstein', 'dracula'],
  },
  {
    slug: 'dawn-of-computing',
    name: 'Dawn of Computing',
    description: 'Historical accounts of programmable calculation and mechanical computation.',
    itemSlugs: ['sketch-of-the-analytical-engine', 'passages-from-the-life-of-a-philosopher'],
  },
];

module.exports = { collections, sections };
