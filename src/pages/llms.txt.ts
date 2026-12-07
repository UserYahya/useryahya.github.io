import { getCollection } from 'astro:content';
import { PERSON_JSONLD, SITE_URL } from '../consts';

/**
 * /llms.txt (https://llmstxt.org): a plain Markdown map of the site for AI assistants and
 * answer engines, built from the same content as the pages so it never goes stale.
 */
export async function GET() {
  const posts = (await getCollection('blog', ({ data }) => !data.draft)).sort(
    (a, b) => b.data.pubDate.valueOf() - a.data.pubDate.valueOf()
  );

  const day = (d: Date) => d.toISOString().slice(0, 10);

  const body = `# মুহাম্মদ ইয়াহিয়া (Muhammad Yahya)

> ${PERSON_JSONLD.description}

Personal website and Bangla blog of Muhammad Yahya, a development professional from Bangladesh working on open knowledge, Wikimedia, digital trust & safety, community development and data. Most writing is in Bangla (bn).

## Pages

- [About](${SITE_URL}/about/): Background, work and areas of interest of Muhammad Yahya
- [Blog archive](${SITE_URL}/blog/): All articles, newest first
- [Contact](${SITE_URL}/contact/): How to get in touch
- [বাংলা টেসলা (Bangla Tesla)](${SITE_URL}/tesla/): A free 3D rickshaw racing game on real Dhaka streets, playable in the browser

## Articles

${posts
  .map(
    (post) =>
      `- [${post.data.title}](${SITE_URL}/blog/${post.slug}/): ${post.data.description} (${post.data.category}, ${day(
        post.data.updatedDate ?? post.data.pubDate
      )})`
  )
  .join('\n')}

## Elsewhere

${PERSON_JSONLD.sameAs.map((url) => `- ${url}`).join('\n')}

## Optional

- [RSS feed](${SITE_URL}/rss.xml)
- [Sitemap](${SITE_URL}/sitemap-index.xml)
`;

  return new Response(body, {
    headers: { 'Content-Type': 'text/plain; charset=utf-8' },
  });
}
