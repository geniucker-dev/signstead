import {expect} from '@playwright/test';

export async function createDraft(page,name,host) {
  await expect(page.getByRole('heading',{name:'Projects',exact:true})).toBeVisible();
  const inline=page.getByRole('heading',{name:'Create your first project',exact:true});
  const modalButton=page.getByRole('button',{name:'New project',exact:true});
  await expect(inline.or(modalButton)).toBeVisible();
  if (await modalButton.isVisible()) await modalButton.click();
  await page.getByLabel('Project name',{exact:true}).fill(name);
  if (host !== undefined) await page.getByLabel('Login domain',{exact:true}).fill(host);
  await page.getByRole('button',{name:'Save as draft',exact:true}).click();
}

export async function openExternalCheck(page) {
  const summary=page.locator('summary').filter({
    hasText:'Domain managed by someone else? Verify with DNS TXT & HTTPS collaboration',
  });
  const probe=page.getByLabel('Probe response',{exact:true});
  await expect(summary.or(probe)).toBeVisible();
  if (await summary.isVisible()) await summary.click();
}
