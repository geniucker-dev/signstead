import {randomUUID} from 'node:crypto';
import {expect} from '@playwright/test';

export async function createDraft(page,name,host) {
  await projectForm(page);
  await page.getByLabel('Project name',{exact:true}).fill(name);
  if (host !== undefined) await page.getByLabel('Login domain',{exact:true}).fill(host);
  await page.getByRole('button',{name:'Save as draft for DNS verification',exact:true}).click();
}

export async function openExternalCheck(page) {
  const summary=page.locator('summary').filter({
    hasText:'Domain managed by someone else? Verify with DNS TXT & HTTPS collaboration',
  });
  const probe=page.getByLabel('Probe response',{exact:true});
  await expect(summary.or(probe)).toBeVisible();
  if (await summary.isVisible()) await summary.click();
}

export async function chooseLanguage(page,name) {
  await page.locator('button[aria-haspopup="menu"].language-menu-trigger').click();
  await page.getByRole('menuitemradio',{name,exact:typeof name==='string'}).click();
}

export const instanceProjects='/api/console/projects';
export const projectAdminApi='/api/project/admin';

export function instanceNavigation(page) {
  return page.getByRole('navigation',{name:'Console navigation'});
}

export function projectNavigation(page) {
  return page.getByRole('navigation',{name:'Project admin'});
}

export async function openInstanceProject(page,name) {
  await instanceNavigation(page).getByRole('button',{name:'Projects',exact:true}).click();
  await page.getByRole('button',{name,exact:true}).click();
  await expect(page.getByRole('heading',{name,exact:true})).toBeVisible();
}

export async function claimProjectInvitation(page,url,password,{admin=false,existing=false}={}) {
  await page.goto(url);
  await expect(page.getByText('Project admin',{exact:true})).toHaveCount(admin?1:0);
  await page.getByLabel(existing?'Current password':'New password',{exact:true}).fill(password);
  if (!existing) await page.getByLabel('Confirm password',{exact:true}).fill(password);
  await page.getByRole('button',{name:'Accept invitation',exact:true}).click();
  await expect(page).toHaveURL(new URL(admin?'/admin':'/account',url).href);
}

async function projectForm(page) {
  await expect(page.getByRole('heading',{name:'Projects',exact:true})).toBeVisible();
  const inline=page.getByRole('heading',{name:'Create project',exact:true});
  const modalButton=page.getByRole('button',{name:'New project',exact:true});
  await expect(inline.or(modalButton)).toBeVisible();
  if (await modalButton.isVisible()) await modalButton.click();
}

export async function createActiveProject(operator,name,origin,{email,password,administrator,issueAdmin=true}={}) {
  if (!await operator.getByRole('heading',{name:'Projects',exact:true}).isVisible()) {
    await instanceNavigation(operator).getByRole('button',{name:'Projects',exact:true}).click();
  }
  await projectForm(operator);
  await operator.getByLabel('Project name',{exact:true}).fill(name);
  await operator.getByLabel('Login domain',{exact:true}).fill(new URL(origin).hostname);
  const firstAdmin=operator.getByRole('checkbox',{name:'Issue initial project admin invitation upon activation'});
  await expect(firstAdmin).toBeChecked();
  if (issueAdmin && email) await operator.getByLabel('Administrator email',{exact:true}).fill(email);
  if (!issueAdmin) await firstAdmin.uncheck();
  await operator.getByLabel('I control this domain and have configured its HTTPS route and certificate.').check();
  await operator.getByRole('button',{name:'Create project',exact:true}).click();
  if (!issueAdmin) {
    await expect(operator.getByText('No active project administrator',{exact:true})).toBeVisible({timeout:30_000});
    return;
  }
  const delivery=operator.getByRole('dialog',{name:'Project administrator invitation'});
  const activation=delivery.getByRole('link',{name:'Open activation link'});
  await expect(activation).toBeVisible({timeout:30_000});
  const invitation=await delivery.getByLabel('Invitation link',{exact:true}).inputValue();
  expect(await activation.getAttribute('href')).toBe(invitation);
  await delivery.getByRole('button',{name:'Done',exact:true}).click();
  await claimProjectInvitation(administrator,invitation,password,{admin:true});
  await expect(administrator.getByRole('heading',{name,exact:true})).toBeVisible();
}

export async function loginProjectAdmin(page,origin,email,password) {
  await page.goto(origin+'/admin');
  await expect(page).toHaveURL(origin+'/login?next=/admin');
  await page.getByLabel('Email',{exact:true}).fill(email);
  await page.getByLabel('Password',{exact:true}).fill(password);
  await page.getByRole('button',{name:'Sign in',exact:true}).click();
  await expect(page).toHaveURL(origin+'/admin');
  await expect(projectNavigation(page)).toBeVisible();
}

export async function apiRequest(page,path,body) {
  return page.evaluate(async ({path,body})=>{
    const base=path.startsWith('/api/console/')?'/api/console':'/api/project';
    let options;
    if (body!==undefined && (path.startsWith('/api/project/') || path.startsWith('/api/console/'))) {
      const headers={'content-type':'application/json'};
      const {csrf}=await navigator.locks.request('signstead-csrf',async()=>{
        const response=await fetch(base+'/csrf');
        return response.ok?response.json():{};
      });
      if (csrf) headers['x-csrf-token']=csrf;
      const status=path.startsWith('/api/project/admin/')
        ?'/api/project/admin/delivery-status'
        :'/api/console/administrators/delivery-status';
      const delivery=await fetch(status);
      if (delivery.ok) headers['x-signstead-delivery-session']=(await delivery.json()).current_session_id;
      options={method:'POST',headers,body:JSON.stringify(body)};
    }
    const response=await fetch(path,options);
    const type=response.headers.get('content-type');
    return {status:response.status,body:type?.includes('application/json')?await response.json():null,
      cache:response.headers.get('cache-control')};
  },{path,body});
}

export async function checkedRequest(page,path,body) {
  const result=await apiRequest(page,path,body);
  expect(result.status,path+' '+(result.body?.error??'')).toBeLessThan(300);
  return result.body;
}

export async function inviteMember(page, email, options = {}) {
  const {links}=await checkedRequest(page,projectAdminApi+'/invite',{
    emails:[email],request_id:randomUUID(),...options,
  });
  return links[0];
}

export async function ensureCardExpanded(card, name) {
  const trigger=name ? card.getByRole('heading',{name,exact:true}).getByRole('button',{name,exact:true}) : card.locator('.card-collapse-trigger');
  await expect(trigger).toBeVisible();
  if (await trigger.getAttribute('aria-expanded')==='false') await trigger.click();
  await expect(trigger).toHaveAttribute('aria-expanded','true');
}

export async function revealCardSecret(card,label) {
  await card.page().bringToFront();
  const field=card.getByRole('textbox',{name:label,exact:true});
  const show=card.getByRole('button',{name:'Show',exact:true});
  await expect(field).toBeVisible();
  if (await show.isVisible()) await show.click();
  await expect(field).toHaveValue(/^[A-Za-z0-9_-]{43}$/);
  const secret=await field.inputValue();
  await card.getByRole('button',{name:'Hide',exact:true}).click();
  return secret;
}

export async function revealSecret(page,kind,row) {
  const response=await apiRequest(page,projectAdminApi+'/secrets/reveal',{
    id:row.id,kind,revision:row.secret_revision,
  });
  expect(response.status,response.body?.error).toBe(200);
  expect(response.cache).toBe('no-store');
  return response.body.secret;
}

async function createRegistration(page,path,body) {
  const created=await checkedRequest(page,projectAdminApi+path,body);
  expect(created).not.toHaveProperty('secret');
  if (!created.secret_retrievable) return created;
  expect(created.secret_revision).toMatch(/^[0-9a-f-]{36}$/);
  expect(created.secret_revision).not.toBe(created.id);
  return {...created,secret:await revealSecret(page,created.kind,created)};
}

export async function createWebsite(page,{redirect_uri,login_uri,trusted,...fields}) {
  return createRegistration(page,'/applications',{
    oidc_enabled:true,redirect_uris:[redirect_uri],launch_url:login_uri,
    consent_mode:trusted?'implicit':'explicit',...fields,
  });
}

export async function createResource(page,fields) {
  return createRegistration(page,'/resources',fields);
}

export async function createMcpClient(page,resource,{redirect_uri,scopes,allow_offline,...fields}) {
  return createRegistration(page,'/applications',{
    oidc_enabled:false,redirect_uris:[redirect_uri],
    resource_grants:[{resource_id:resource.id,scopes,allow_offline}],...fields,
  });
}
