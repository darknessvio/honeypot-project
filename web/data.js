// Fake catalog for "Repository of Remnants". All items are placeholders. Nothing is stored or served.
const sections = {
  cybersecurity: { name: 'Cybersecurity', blurb: 'Field guides, incident notes and threat write-ups.' },
  classics:      { name: 'Classic Books', blurb: 'Public-domain literature, preserved as found.' },
  linux:         { name: 'Linux Documentation', blurb: 'Manuals, how-tos and filesystem notes.' },
  papers:        { name: 'Research Papers', blurb: 'Archived papers on networks, systems and security.' },
};

const items = [
  { id: 1,  section: 'cybersecurity', title: 'A Field Guide to Web Attacks', author: 'Archive Staff', year: 2019, desc: 'Common web attack patterns explained with diagrams.' },
  { id: 2,  section: 'cybersecurity', title: 'Incident Response Notebook', author: 'Archive Staff', year: 2021, desc: 'A checklist-style notebook for handling security incidents.' },
  { id: 3,  section: 'cybersecurity', title: 'Understanding Honeypots', author: 'Archive Staff', year: 2020, desc: 'How decoy systems collect knowledge about attackers.' },
  { id: 4,  section: 'classics', title: 'Frankenstein', author: 'Mary Shelley', year: 1818, desc: 'A scientist creates life and flees from the consequences.' },
  { id: 5,  section: 'classics', title: 'Dracula', author: 'Bram Stoker', year: 1897, desc: 'A letters-and-diaries tale of a count who travels to England.' },
  { id: 6,  section: 'classics', title: 'The Time Machine', author: 'H. G. Wells', year: 1895, desc: 'A traveler journeys to the far future.' },
  { id: 7,  section: 'linux', title: 'The Filesystem Hierarchy Explained', author: 'Archive Staff', year: 2018, desc: 'What lives in /etc, /var, /home and why.' },
  { id: 8,  section: 'linux', title: 'Shell Scripting Basics', author: 'Archive Staff', year: 2017, desc: 'Variables, loops and pipes for beginners.' },
  { id: 9,  section: 'linux', title: 'Users, Groups and Permissions', author: 'Archive Staff', year: 2022, desc: 'A short manual on Linux access control.' },
  { id: 10, section: 'papers', title: 'Patterns in Automated Login Attempts', author: 'Remnants Research Group', year: 2023, desc: 'A study of repeated login behaviour on exposed services.' },
  { id: 11, section: 'papers', title: 'Decoy Systems for Early Warning', author: 'Remnants Research Group', year: 2022, desc: 'Using fake services to detect intrusions early.' },
  { id: 12, section: 'papers', title: 'Fingerprinting Scanning Tools', author: 'Remnants Research Group', year: 2021, desc: 'Telling tools apart by how they request pages.' },
];

module.exports = { sections, items };
