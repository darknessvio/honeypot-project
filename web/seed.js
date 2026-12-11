'use strict';

require('dotenv').config();
const fs = require('fs');
const path = require('path');
const { connect, disconnect } = require('./db');
const { sections } = require('./data');
const { articles } = require('./content');
const Item = require('./models/Item');
const Section = require('./models/Section');

const manuscriptDirectory = path.join(__dirname, '..', 'data', 'manuscripts');
const gutenbergSource = 'Text from Project Gutenberg, public domain';

const classicWorks = [
  {
    file: 'frankenstein.txt',
    slug: 'frankenstein',
    title: 'Frankenstein; or, The Modern Prometheus',
    author: 'Mary Shelley',
    year: '1818',
    summary: 'A frame narrative of scientific ambition, responsibility, and the consequences of abandonment.',
    intro: 'Mary Shelley’s novel remains a foundational work of speculative fiction because it asks what responsibility follows discovery. Its nested accounts make readers reconstruct events from letters and testimony, while the creator and the created each challenge easy judgments about blame. The story is often reduced to a warning about science, but its enduring force lies in questions of care, isolation, education, and social rejection. Reading it as an archive of voices also reveals how perspective shapes evidence: no single narrator possesses the whole account. This edition preserves the public-domain text as a record of a work that continues to inform debates about technology and human obligation.',
    tags: ['gothic', 'science', 'responsibility'],
  },
  {
    file: 'dracula.txt',
    slug: 'dracula',
    title: 'Dracula',
    author: 'Bram Stoker',
    year: '1897',
    summary: 'A documentary Gothic novel assembled from journals, letters, telegrams, and recorded testimony.',
    intro: 'Bram Stoker builds Dracula from diaries, letters, telegrams, and phonograph records, making the act of preserving evidence part of the drama. The characters compare documents, synchronize accounts, and turn private notes into a collective record. That structure gives the novel a special place in an archive devoted to fragments: its narrative is assembled rather than delivered by one all-knowing voice. The book also captures Victorian anxieties about travel, technology, medicine, and social change. Its public-domain text invites readers to notice both the suspense of the story and the practical work of organizing testimony into a coherent account.',
    tags: ['gothic', 'letters', 'diaries'],
  },
  {
    file: 'the-time-machine.txt',
    slug: 'the-time-machine',
    title: 'The Time Machine',
    author: 'H. G. Wells',
    year: '1895',
    summary: 'A traveler reports a journey into the distant future and the social divisions he finds there.',
    intro: 'H. G. Wells’s compact novel helped establish time travel as a powerful device for social speculation. The traveler’s journey turns the distant future into a mirror for class, labor, and the consequences of historical change. Its frame narrator must decide how much of an extraordinary account to believe, making the telling itself an act of evidence and persuasion. The machine is less important than the questions its journey exposes: what societies inherit, what they forget, and how present arrangements can shape future lives. Preserved here as a public-domain text, it remains a clear example of imaginative fiction used to examine social systems.',
    tags: ['science fiction', 'time travel', 'society'],
  },
  {
    file: 'dancing-men.txt',
    slug: 'the-adventure-of-the-dancing-men',
    title: 'The Adventure of the Dancing Men',
    author: 'Arthur Conan Doyle',
    year: '1903',
    summary: 'Sherlock Holmes investigates a series of small figures that encode a dangerous message.',
    intro: 'In this Sherlock Holmes story, a sequence of childlike figures becomes a cipher whose meaning must be recovered from repetition and context. Doyle turns cryptanalysis into a narrative engine: the marks appear harmless until their pattern is recognized, and interpretation changes the stakes of every later message. The story is notable for making the reader inspect a visual code alongside Holmes rather than merely hear a solution. It also reflects an enduring archival problem: a document can preserve a message while concealing how it should be read. The text is a public-domain selection from The Return of Sherlock Holmes.',
    tags: ['cipher', 'detective fiction', 'Sherlock Holmes'],
  },
  {
    file: 'scandal-in-bohemia.txt',
    slug: 'a-scandal-in-bohemia',
    title: 'A Scandal in Bohemia',
    author: 'Arthur Conan Doyle',
    year: '1891',
    summary: 'Holmes confronts Irene Adler, whose judgment defeats his assumptions about evidence.',
    intro: '“A Scandal in Bohemia” introduces Irene Adler, a character whose importance comes from seeing through Holmes rather than simply matching his methods. The case revolves around a photograph, a search for evidence, and the risks of assuming that intelligence belongs to one side alone. Doyle’s story invites readers to consider how observation can be shaped by expectation and how a person may protect private information without force. Its short form makes each clue carry weight, while the conclusion complicates the detective’s confidence. This public-domain story from The Adventures of Sherlock Holmes remains a useful study in privacy, inference, and misdirection.',
    tags: ['detective fiction', 'privacy', 'Sherlock Holmes'],
  },
  {
    file: 'the-gold-bug.txt',
    slug: 'the-gold-bug',
    title: 'The Gold-Bug',
    author: 'Edgar Allan Poe',
    year: '1843',
    summary: 'A cryptogram and a chain of deductions lead to a buried treasure.',
    intro: 'Edgar Allan Poe’s “The Gold-Bug” brought code-breaking to a wide popular audience through a story that makes the cipher central to the plot. The solution depends on frequency, repeated symbols, language, and patient testing rather than a magical leap. Poe also dramatizes how a written artifact can invite competing interpretations until a method narrows the possibilities. The tale is valuable both as adventure fiction and as an early popular account of cryptographic reasoning. Modern readers should distinguish its historical puzzle conventions from contemporary security practice, but the pleasure of methodical inference remains. This edition preserves a public-domain story first published in 1843.',
    tags: ['cryptography', 'cipher', 'Edgar Allan Poe'],
  },
  {
    file: 'the-purloined-letter.txt',
    slug: 'the-purloined-letter',
    title: 'The Purloined Letter',
    author: 'Edgar Allan Poe',
    year: '1844',
    summary: 'C. Auguste Dupin solves a case by questioning where a sought-after letter could be hidden.',
    intro: 'Poe’s “The Purloined Letter” is a foundational detective story about attention, concealment, and the limits of routine search. Dupin succeeds not by examining every hiding place more thoroughly, but by modeling how the letter’s holder thinks and by recognizing that an object can be hidden in plain sight. The tale has influenced later discussions of information, visibility, and interpretation far beyond detective fiction. It asks readers to examine the assumptions built into a search method: what is overlooked when investigators expect secrecy to look a certain way? This public-domain text rewards close reading of both the physical clue and the reasoning around it.',
    tags: ['detective fiction', 'concealment', 'Edgar Allan Poe'],
  },
  {
    file: 'a-few-words-on-secret-writing.txt',
    slug: 'a-few-words-on-secret-writing',
    title: 'A Few Words on Secret Writing',
    author: 'Edgar Allan Poe',
    year: '1841',
    summary: 'Poe reflects on cryptography, newspaper puzzles, and methods of reading concealed messages.',
    intro: 'This short essay records Poe’s public interest in secret writing and the challenge of distinguishing a genuine cipher from an unreadable sequence. It is historically interesting because it presents cryptography not only as a tool of diplomacy but as a puzzle that can engage ordinary readers. Poe discusses methods of reasoning from letter patterns and invites correspondence about unsolved messages. The piece also shows the limits of its period: some claims reflect nineteenth-century assumptions rather than modern cryptographic knowledge. Read alongside his fiction, it reveals how Poe moved between entertainment, analysis, and public debate about codes. The essay is preserved here as a public-domain text.',
    tags: ['cryptography', 'essay', 'Edgar Allan Poe'],
  },
  {
    file: 'the-art-of-war.txt',
    slug: 'the-art-of-war',
    title: 'The Art of War',
    author: 'Sun Tzu, translated by Lionel Giles',
    year: '1910',
    summary: 'A concise treatise on planning, information, deception, and the costs of conflict.',
    intro: 'The Art of War is a compact strategic text whose influence comes partly from its emphasis on preparation and information rather than force alone. Lionel Giles’s 1910 translation made the work accessible to English-language readers and remains an important artifact in the reception history of the text. Its discussions of deception and positioning have been applied well beyond military history, sometimes too casually; context matters when moving principles between domains. This edition invites readers to examine the work as a historical document and a structured argument, not as a collection of detached slogans. The translated text is public domain.',
    tags: ['strategy', 'history', 'deception'],
  },
  {
    file: 'aeneid-book-2.txt',
    slug: 'the-aeneid-book-ii',
    title: 'The Aeneid, Book II',
    author: 'Virgil, translated by John Dryden',
    year: '1697',
    summary: 'Aeneas recounts the fall of Troy and the deception of the wooden horse.',
    intro: 'Book II of Virgil’s Aeneid presents the fall of Troy through Aeneas’s retrospective account, including the wooden horse that becomes an emblem of strategic deception. The episode is not simply a tale of a trick: it is a story about warnings ignored, signs misread, and the difficulty of acting under uncertainty. John Dryden’s English translation gives the passage a distinct literary voice and has its own place in the history of classical reception. Reading the book as a discrete archival item preserves both its narrative force and its relationship to the larger epic. This public-domain selection centers on the Trojan Horse episode.',
    tags: ['epic poetry', 'deception', 'classics'],
  },
  {
    file: 'journey-to-the-centre-of-the-earth.txt',
    slug: 'journey-to-the-centre-of-the-earth',
    title: 'Journey to the Centre of the Earth',
    author: 'Jules Verne',
    year: '1864',
    summary: 'A coded note launches an expedition into the imagined depths of the Earth.',
    intro: 'Jules Verne begins this adventure with a manuscript whose runic inscription must be deciphered before the expedition can begin. The coded document makes reading, translation, and interpretation the first acts of exploration; the journey underground follows a journey through a text. Verne blends scientific curiosity with imaginative geography, reflecting nineteenth-century confidence in discovery while acknowledging how much remained unknown. The novel’s enduring appeal comes from this combination of puzzle and travel narrative. Its public-domain text is especially suited to an archive of remnants because a recovered fragment becomes the hinge between ordinary study and extraordinary action.',
    tags: ['cipher', 'adventure', 'Jules Verne'],
  },
  {
    file: 'analytical-engine.txt',
    slug: 'sketch-of-the-analytical-engine',
    title: 'Sketch of the Analytical Engine, with Notes',
    author: 'Ada Lovelace',
    year: '1843',
    summary: 'Ada Lovelace’s notes explain the design and potential of Babbage’s proposed engine.',
    intro: 'Ada Lovelace’s 1843 notes on Charles Babbage’s Analytical Engine are a landmark in the history of computing because they explain a general-purpose calculating design and include a detailed procedure for calculating Bernoulli numbers. The notes move beyond mechanical description to ask what a machine might manipulate when its operations are properly represented, while also recognizing limits to what it can originate. Calling the work simply “the first program” can obscure its collaborative and historical context, but its algorithmic reasoning is unmistakably significant. Preserved as a public-domain document, it offers readers a primary source for the early imagination of programmable computation.',
    tags: ['computing', 'Ada Lovelace', 'history'],
  },
  {
    file: 'passages-from-the-life-of-a-philosopher.txt',
    slug: 'passages-from-the-life-of-a-philosopher',
    title: 'Passages from the Life of a Philosopher',
    author: 'Charles Babbage',
    year: '1864',
    summary: 'Babbage reflects on calculation, mechanical invention, and the development of his engines.',
    intro: 'Charles Babbage’s memoir provides a first-person account of the ambitions and practical difficulties behind his calculating engines. It is useful not only for technical history but also for understanding how invention depends on workshops, funding, collaborators, and public explanation. The book documents a long effort to make calculation more systematic and mechanical, while revealing the distance between a design and a completed machine. Read alongside Lovelace’s notes, it gives an additional perspective on the intellectual and material history of computing. This public-domain text is presented as a historical source, not a modern engineering manual.',
    tags: ['computing', 'history', 'Charles Babbage'],
  },
];

const restrictedRecords = [
  {
    slug: 'internal-incident-reports-2024',
    section: 'research-papers',
    title: 'Internal Incident Reports 2024',
    author: 'Repository Operations',
    year: '2024',
    summary: 'A restricted index of incident summaries prepared for internal review.',
    intro: 'This restricted record describes the repository’s internal incident-report collection and its review status. Access is limited while the records are being assessed for privacy and preservation requirements. The catalogue entry is available to help researchers request the appropriate review.',
    chapters: [{ title: 'Catalogue note', body: 'Incident report materials remain restricted pending staff review.' }],
    access: 'restricted',
    source: 'Repository Operations, internal catalogue.',
    tags: ['incident response', 'operations'],
  },
  {
    slug: 'staff-operations-handbook',
    section: 'research-papers',
    title: 'Staff Operations Handbook',
    author: 'Repository Operations',
    year: '2024',
    summary: 'Internal procedures for collection handling, review, and continuity.',
    intro: 'The staff handbook records internal procedures used to coordinate collection work. It includes operational guidance intended for staff and is not part of the public reading collection. Researchers may request access with an institutional affiliation and a short description of their work.',
    chapters: [{ title: 'Catalogue note', body: 'The handbook is available by request after staff review.' }],
    access: 'restricted',
    source: 'Repository Operations, internal catalogue.',
    tags: ['staff', 'operations'],
  },
  {
    slug: 'donor-and-partner-correspondence',
    section: 'research-papers',
    title: 'Donor and Partner Correspondence',
    author: 'Repository Administration',
    year: '2024',
    summary: 'A catalogue of correspondence concerning donations and institutional partnerships.',
    intro: 'This catalogue entry describes correspondence held for administrative and archival reference. The underlying records may contain personal or confidential material and are restricted while review is pending. Access requests are evaluated by repository staff.',
    chapters: [{ title: 'Catalogue note', body: 'Correspondence is not reproduced in this public catalogue.' }],
    access: 'restricted',
    source: 'Repository Administration, internal catalogue.',
    tags: ['correspondence', 'donors'],
  },
  {
    slug: 'digitization-server-maintenance-log',
    section: 'linux-docs',
    title: 'Digitization Server Maintenance Log',
    author: 'Digital Preservation Team',
    year: '2024',
    summary: 'Maintenance entries for the repository’s digitization service.',
    intro: 'The maintenance log is an internal operational record of service changes and preservation work. Its contents are restricted to prevent disclosure of infrastructure details. The catalogue record provides general context for research enquiries without exposing the underlying log.',
    chapters: [{ title: 'Catalogue note', body: 'Infrastructure details are withheld from the public record.' }],
    access: 'restricted',
    source: 'Digital Preservation Team, internal catalogue.',
    tags: ['digitization', 'maintenance'],
  },
  {
    slug: 'preservation-vault-access-register',
    section: 'classic-manuscripts',
    title: 'Preservation Vault Access Register',
    author: 'Collections Stewardship',
    year: '2024',
    summary: 'A restricted register documenting supervised access to preservation materials.',
    intro: 'This register documents administrative access to materials held for preservation. Names and related details are withheld from the public catalogue. Requests for scholarly access are considered individually after a privacy and collections review.',
    chapters: [{ title: 'Catalogue note', body: 'The register is retained for internal collections administration.' }],
    access: 'restricted',
    source: 'Collections Stewardship, internal catalogue.',
    tags: ['preservation', 'register'],
  },
  {
    slug: 'network-boundary-review-2024',
    section: 'cybersecurity',
    title: 'Network Boundary Review 2024',
    author: 'Systems Review Group',
    year: '2024',
    summary: 'An internal review record covering network policy and service boundaries.',
    intro: 'The review record summarizes internal governance work on service boundaries and access policy. Technical details are restricted and are not reproduced here. Researchers may submit a request that explains their institutional affiliation and intended use.',
    chapters: [{ title: 'Catalogue note', body: 'Detailed network review materials are available only after approval.' }],
    access: 'restricted',
    source: 'Systems Review Group, internal catalogue.',
    tags: ['network', 'governance'],
  },
];

function stripGutenbergBoilerplate(text) {
  let content = text.replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n');
  content = content.replace(/[\s\S]*?\*\*\*\s*START OF (?:THE|THIS) PROJECT GUTENBERG EBOOK[^\n]*\*\*\*[^\n]*\n/i, '');
  content = content.replace(/\n?\*\*\*\s*END OF (?:THE|THIS) PROJECT GUTENBERG EBOOK[\s\S]*$/i, '');
  return content.trim();
}

function isolateAeneidBookTwo(text) {
  const start = text.search(/^\s*(?:BOOK|BOOK THE)\s+(?:II|2|SECOND)\b/im);
  if (start < 0) return text;
  const tail = text.slice(start);
  const nextBook = tail.slice(1).search(/^\s*(?:BOOK|BOOK THE)\s+(?:III|3|THIRD)\b/im);
  return nextBook < 0 ? tail : tail.slice(0, nextBook + 1);
}

function splitIntoChapters(text) {
  const lines = text.replace(/\r\n?/g, '\n').split('\n');
  const heading = /^\s*(?:(?:CHAPTER|LETTER|BOOK|PART|ACT|SECTION)\s+(?:[IVXLCDM]+|[A-Z]+|\d+)\b(?:\s*[:.-]\s*.*)?|NOTES?\s+[A-Z]|\[(?:Illustration|Illustrations)\])\s*$/i;
  const chapters = [];
  let title = '';
  let body = [];
  for (const line of lines) {
    if (heading.test(line) && body.join('\n').trim()) {
      chapters.push({ title: title || `Section ${chapters.length + 1}`, body: body.join('\n').trim() });
      title = line.trim();
      body = [];
    } else if (heading.test(line) && !body.join('\n').trim()) {
      title = line.trim();
    } else {
      body.push(line);
    }
  }
  if (body.join('\n').trim()) {
    chapters.push({ title: title || `Section ${chapters.length + 1}`, body: body.join('\n').trim() });
  }
  if (chapters.length) return chapters;

  const paragraphs = text.split(/\n\s*\n/).map(part => part.trim()).filter(Boolean);
  const sections = [];
  let buffer = '';
  for (const paragraph of paragraphs) {
    if (buffer && `${buffer}\n\n${paragraph}`.length > 6000) {
      sections.push({ title: `Section ${sections.length + 1}`, body: buffer.trim() });
      buffer = paragraph;
    } else {
      buffer = buffer ? `${buffer}\n\n${paragraph}` : paragraph;
    }
  }
  if (buffer.trim()) sections.push({ title: `Section ${sections.length + 1}`, body: buffer.trim() });
  return sections;
}

function loadManuscripts() {
  const manifestFile = path.join(manuscriptDirectory, 'manifest.json');
  if (!fs.existsSync(manifestFile)) {
    console.warn('No manuscript manifest found; run npm run manuscripts first.');
    return [];
  }
  let manifest;
  try {
    manifest = JSON.parse(fs.readFileSync(manifestFile, 'utf8'));
  } catch (error) {
    throw new Error(`Could not read manuscript manifest: ${error.message}`);
  }
  if (!Array.isArray(manifest)) throw new Error('Manuscript manifest must be an array.');

  const loaded = [];
  for (const entry of manifest) {
    const file = path.join(manuscriptDirectory, entry.file);
    if (!fs.existsSync(file)) {
      console.warn(`Skipping missing manuscript: ${path.relative(path.join(__dirname, '..'), file)}`);
      continue;
    }
    let text = stripGutenbergBoilerplate(fs.readFileSync(file, 'utf8').replace(/\r\n?/g, '\n'));
    if (entry.slug === 'the-aeneid-book-ii') text = isolateAeneidBookTwo(text);
    const chapters = splitIntoChapters(text);
    if (!chapters.length) {
      console.warn(`Skipping ${entry.file}: no readable text found.`);
      continue;
    }
    loaded.push({
      slug: entry.slug,
      section: 'classic-manuscripts',
      title: entry.title,
      author: entry.author,
      year: '',
      summary: entry.summary,
      intro: entry.summary,
      chapters,
      access: 'public',
      source: `${gutenbergSource}: ${entry.sourceUrl}`,
      coverUrl: entry.coverUrl || `https://www.gutenberg.org/cache/epub/${entry.gutenbergId}/pg${entry.gutenbergId}.cover.medium.jpg`,
      tags: [entry.collection],
    });
  }
  return loaded;
}

function validateContent(manuscripts) {
  const failures = [];
  for (const article of articles) {
    const wordCount = article.chapters.map(chapter => chapter.body).join(' ').trim().split(/\s+/).length;
    if (wordCount < 400 || wordCount > 900) {
      failures.push(`${article.slug}: ${wordCount} words (required 400-900)`);
    }
  }
  if (manuscripts.length + articles.length < 30) {
    failures.push(`Only ${manuscripts.length + articles.length} items are defined (required at least 30).`);
  }
  if (failures.length) throw new Error(`Seed content validation failed:\n${failures.join('\n')}`);
}

async function seed() {
  const manuscripts = loadManuscripts();
  validateContent(manuscripts);
  await connect();
  await Promise.all([Section.init(), Item.init()]);
  for (const section of sections) {
    await Section.updateOne({ slug: section.slug }, { $set: section }, { upsert: true });
  }
  const items = [
    ...manuscripts,
    ...restrictedRecords,
    ...articles.map(article => ({
      ...article,
      access: article.slug === 'research-session-storage-tradeoffs' || article.slug === 'linux-backup-verification'
        ? 'members'
        : 'public',
      source: 'Original article by the Repository of Remnants editorial team.',
    })),
  ];
  for (const item of items) {
    await Item.updateOne({ slug: item.slug }, { $set: item }, { upsert: true });
  }
  console.log(`Upserted ${sections.length} sections and ${items.length} items. Existing users were not changed.`);
}

if (require.main === module) {
  seed()
    .catch(error => {
      console.error('Seed failed:', error.message);
      process.exitCode = 1;
    })
    .finally(async () => {
      try {
        await disconnect();
      } catch (error) {
        console.error('Failed to disconnect from MongoDB:', error.message);
        process.exitCode = 1;
      }
    });
}

module.exports = {
  classicWorks,
  restrictedRecords,
  loadManuscripts,
  splitIntoChapters,
  stripGutenbergBoilerplate,
  validateContent,
};
