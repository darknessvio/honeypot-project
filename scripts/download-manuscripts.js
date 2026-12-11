'use strict';

const fs = require('fs');
const path = require('path');

const outputDirectory = path.join(__dirname, '..', 'data', 'manuscripts');
const works = [
  { slug: 'frankenstein', gutenbergId: 84, title: 'Frankenstein; or, The Modern Prometheus', author: 'Mary Shelley', birthYear: 1797, collection: 'Gothic Fiction', origin: 'United Kingdom', file: 'frankenstein.txt', summary: 'A scientist creates a life and confronts the consequences of abandonment.' },
  { slug: 'dracula', gutenbergId: 345, title: 'Dracula', author: 'Bram Stoker', birthYear: 1847, collection: 'Gothic Fiction', origin: 'Ireland', file: 'dracula.txt', summary: 'A documentary Gothic novel assembled from journals, letters, telegrams, and testimony.' },
  { slug: 'the-time-machine', gutenbergId: 35, title: 'The Time Machine', author: 'H. G. Wells', birthYear: 1866, collection: 'Science Fiction', origin: 'United Kingdom', file: 'the-time-machine.txt', summary: 'A traveler reports a journey into the distant future and the divisions he finds there.' },
  { slug: 'the-adventure-of-the-dancing-men', gutenbergId: 108, title: 'The Adventure of the Dancing Men', author: 'Arthur Conan Doyle', birthYear: 1859, collection: 'Detective Fiction', origin: 'United Kingdom', file: 'dancing-men.txt', summary: 'Sherlock Holmes investigates a cipher made from repeated dancing figures.' },
  { slug: 'a-scandal-in-bohemia', gutenbergId: 1661, title: 'A Scandal in Bohemia', author: 'Arthur Conan Doyle', birthYear: 1859, collection: 'Detective Fiction', origin: 'United Kingdom', file: 'scandal-in-bohemia.txt', summary: 'Holmes confronts Irene Adler, whose judgment defeats his assumptions.' },
  { slug: 'the-gold-bug', gutenbergId: 2147, title: 'The Gold-Bug', author: 'Edgar Allan Poe', birthYear: 1809, collection: 'Cryptography', origin: 'United States', file: 'the-gold-bug.txt', summary: 'A cryptogram and a chain of deductions lead to a buried treasure.' },
  { slug: 'the-purloined-letter', gutenbergId: 2148, title: 'The Purloined Letter', author: 'Edgar Allan Poe', birthYear: 1809, collection: 'Detective Fiction', origin: 'United States', file: 'the-purloined-letter.txt', summary: 'C. Auguste Dupin finds a letter hidden by refusing to search for an unlikely hiding place.' },
  { slug: 'a-few-words-on-secret-writing', gutenbergId: 11916, title: 'A Few Words on Secret Writing', author: 'Edgar Allan Poe', birthYear: 1809, collection: 'Cryptography', origin: 'United States', file: 'a-few-words-on-secret-writing.txt', summary: 'Poe reflects on cryptography, newspaper puzzles, and reading concealed messages.' },
  { slug: 'the-art-of-war', gutenbergId: 132, title: 'The Art of War', author: 'Sun Tzu, translated by Lionel Giles', birthYear: 551, collection: 'Strategy', origin: 'Ancient China', file: 'the-art-of-war.txt', summary: 'A concise treatise on planning, information, deception, and the costs of conflict.' },
  { slug: 'the-aeneid-book-ii', gutenbergId: 228, title: 'The Aeneid, Book II', author: 'Virgil, translated by John Dryden', birthYear: -70, collection: 'Epic Poetry', origin: 'Roman Empire', file: 'aeneid-book-2.txt', summary: 'Aeneas recounts the fall of Troy and the deception of the wooden horse.' },
  { slug: 'journey-to-the-centre-of-the-earth', gutenbergId: 1881, title: 'Journey to the Centre of the Earth', author: 'Jules Verne', birthYear: 1828, collection: 'Science Fiction', origin: 'France', file: 'journey-to-the-centre-of-the-earth.txt', summary: 'A coded note launches an expedition into the imagined depths of the Earth.' },
  { slug: 'sketch-of-the-analytical-engine', gutenbergId: 7546, title: 'Sketch of the Analytical Engine, with Notes', author: 'Ada Lovelace', birthYear: 1815, collection: 'Computing History', origin: 'United Kingdom', file: 'analytical-engine.txt', summary: 'Ada Lovelace explains the design and potential of Babbage’s proposed engine.' },
  { slug: 'passages-from-the-life-of-a-philosopher', gutenbergId: 1216, title: 'Passages from the Life of a Philosopher', author: 'Charles Babbage', birthYear: 1791, collection: 'Computing History', origin: 'United Kingdom', file: 'passages-from-the-life-of-a-philosopher.txt', summary: 'Babbage reflects on calculation, mechanical invention, and the development of his engines.' },
];

async function downloadWork(work) {
  const urls = [
    `https://www.gutenberg.org/cache/epub/${work.gutenbergId}/pg${work.gutenbergId}.txt`,
    `https://www.gutenberg.org/files/${work.gutenbergId}/${work.gutenbergId}-0.txt`,
  ];
  let response = null;
  for (const url of urls) {
    try {
      response = await fetch(url);
      if (response.ok) break;
    } catch (error) {
      response = null;
    }
  }
  if (!response || !response.ok) throw new Error(`Could not download ${work.title} (Gutenberg ID ${work.gutenbergId})`);
  const text = await response.text();
  fs.writeFileSync(path.join(outputDirectory, work.file), text.replace(/\r\n?/g, '\n'), 'utf8');
}

async function main() {
  fs.mkdirSync(outputDirectory, { recursive: true });
  const manifest = [];
  for (const work of works) {
    try {
      await downloadWork(work);
      manifest.push({
        slug: work.slug,
        gutenbergId: work.gutenbergId,
        title: work.title,
        author: work.author,
        birthYear: work.birthYear,
        collection: work.collection,
        origin: work.origin,
        file: work.file,
        sourceUrl: `https://www.gutenberg.org/ebooks/${work.gutenbergId}`,
        coverUrl: `https://www.gutenberg.org/cache/epub/${work.gutenbergId}/pg${work.gutenbergId}.cover.medium.jpg`,
        summary: work.summary,
      });
      console.log(`Downloaded ${work.title}`);
    } catch (error) {
      console.warn(`Skipped ${work.title}: ${error.message}`);
    }
  }
  fs.writeFileSync(path.join(outputDirectory, 'manifest.json'), `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
  console.log(`Wrote manifest with ${manifest.length} manuscripts.`);
}

main().catch(error => {
  console.error(error.message);
  process.exitCode = 1;
});
