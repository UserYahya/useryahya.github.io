import { defineConfig } from 'astro/config';
import tailwind from '@astrojs/tailwind';
import sitemap from '@astrojs/sitemap';
import { readdirSync, readFileSync } from 'node:fs';

// Map each blog post URL to its last-modified date so the sitemap carries <lastmod>
const blogDir = new URL('./src/content/blog/', import.meta.url);
const postDates = new Map(
  readdirSync(blogDir)
    .filter((file) => file.endsWith('.md') || file.endsWith('.mdx'))
    .map((file) => {
      const source = readFileSync(new URL(file, blogDir), 'utf-8');
      // Reads `name: value`, `name: "value"` or `name: 'value'`; an empty value (e.g. updatedDate: '') yields ''
      const field = (name) =>
        source.match(new RegExp(`^${name}:[ \\t]*["']?([^"'\\r\\n]*)`, 'm'))?.[1]?.trim();
      const slug = field('slug') || file.replace(/\.mdx?$/, '');
      const date = field('updatedDate') || field('pubDate');
      return [`https://yahya.bd/blog/${slug}/`, date?.slice(0, 10)];
    })
);

// https://astro.build/config
export default defineConfig({
  site: 'https://yahya.bd',
  base: '/',
  integrations: [
    tailwind({
      applyBaseStyles: false,
    }),
    sitemap({
      // Static pages served from public/ that Astro doesn't know about
      customPages: ['https://yahya.bd/tesla/'],
      filter: (page) => !page.includes('/admin/'),
      serialize(item) {
        const lastmod = postDates.get(item.url);
        if (lastmod && /^\d{4}-\d{2}-\d{2}$/.test(lastmod)) item.lastmod = lastmod;
        return item;
      },
    }),
  ],
});
