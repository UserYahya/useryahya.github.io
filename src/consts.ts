import { createHash } from 'node:crypto';

/** Portrait on Wikimedia Commons (File: name without the prefix). */
export const PORTRAIT_FILE = 'Muhammad Yahya - WikiConference India 2026 - Day 1 2026-09-04.jpg';

/**
 * Thumbnail widths Wikimedia serves to hotlinkers; any other width is rejected with HTTP 400.
 * https://www.mediawiki.org/wiki/Common_thumbnail_sizes
 */
const COMMONS_THUMB_WIDTHS = [20, 40, 60, 120, 250, 330, 500, 960, 1280, 1920, 3840];

/**
 * Build the upload.wikimedia.org thumbnail URL for a Commons file at the given width.
 * Commons shards files by the first two hex digits of the MD5 of the underscored name.
 */
export function commonsThumb(file: string, width: (typeof COMMONS_THUMB_WIDTHS)[number]): string {
  if (!COMMONS_THUMB_WIDTHS.includes(width)) {
    throw new Error(`commonsThumb: ${width}px is not a standard Commons width (${COMMONS_THUMB_WIDTHS.join(', ')})`);
  }
  const name = file.trim().replace(/ /g, '_');
  const hash = createHash('md5').update(name).digest('hex');
  const encoded = encodeURIComponent(name);
  return `https://upload.wikimedia.org/wikipedia/commons/thumb/${hash[0]}/${hash.slice(0, 2)}/${encoded}/${width}px-${encoded}`;
}

export const SITE_URL = 'https://yahya.bd';

/**
 * The site owner as a schema.org Person. Emitted on every page (via SEO.astro) so search and
 * answer engines can tie every article to the same entity and its other profiles (sameAs).
 */
export const PERSON_JSONLD = {
  '@type': 'Person',
  '@id': `${SITE_URL}/#person`,
  name: 'মুহাম্মদ ইয়াহিয়া',
  alternateName: ['Muhammad Yahya', 'Yahya'],
  url: `${SITE_URL}/about/`,
  image: `${SITE_URL}/images/yahya.png`,
  jobTitle: 'Development Professional',
  nationality: 'Bangladeshi',
  alumniOf: [
    {
      '@type': 'CollegeOrUniversity',
      name: 'Bangladesh University of Engineering and Technology (BUET)',
    },
  ],
  description:
    'মুহাম্মদ ইয়াহিয়া একজন ডেভেলপমেন্ট প্রফেশনাল, যিনি প্রযুক্তি, উন্মুক্ত জ্ঞান, ডিজিটাল ট্রাস্ট অ্যান্ড সেফটি, কমিউনিটি ডেভেলপমেন্ট ও তথ্যভিত্তিক উদ্যোগের সংযোগস্থলে কাজ করেন।',
  sameAs: [
    'https://meta.wikimedia.org/wiki/User:Yahya',
    'https://github.com/UserYahya',
    'https://linkedin.com/in/ieahhiea',
    'https://mudra.yahya.bd',
  ],
  knowsAbout: [
    'Open Knowledge',
    'Community Development',
    'Digital Trust & Safety',
    'Technology',
    'Data & Analytics',
    'Wikimedia Governance',
    'Wikidata & Structured Data',
    'Business Information Technology',
    'Mathematics',
    'Digital Policy',
    'Travel & Documentation',
  ],
};
