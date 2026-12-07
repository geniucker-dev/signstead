import {randomUUID} from 'node:crypto';
import {inviteMember,ensureCardExpanded,apiRequest,checkedRequest,projectAdminApi,projectNavigation} from './console-ui.mjs';
import { expect } from '@playwright/test';

export async function exerciseGroupAccess({
  page, projectB, member, browser, issuer, login, email, password, client, authRequest, tokenExchange, userinfo,
}) {
  const details = admin => checkedRequest(admin,projectAdminApi+'/workspace');
  const update = async (path,body) => expect((await apiRequest(page,projectAdminApi+path,body)).status).toBe(204);
  const group = async (page,name) => {
    await projectNavigation(page).getByRole('button',{name:'Groups',exact:true}).click();
    await page.getByLabel('Create a group',{exact:true}).fill(name);
    await page.getByRole('button',{name:'Create group',exact:true}).click();
    await expect(page.getByRole('heading',{name,exact:true})).toBeVisible();
  };

  await group(page,'Readers');
  await group(page,'Reviewers');
  const firstDetails = await details(page);
  const readers = firstDetails.groups.find(g => g.name === 'Readers').id;
  const reviewers = firstDetails.groups.find(g => g.name === 'Reviewers').id;
  const user_id = firstDetails.members.find(m => m.email === email).id;
  await group(projectB,'Readers');
  const secondDetails = await details(projectB);
  const secondReaders = secondDetails.groups.find(g => g.name === 'Readers').id;
  expect(secondReaders).not.toBe(readers);
  expect((await apiRequest(projectB,projectAdminApi+'/groups/'+readers+'/membership',{
    user_id:secondDetails.members.find(m => m.email === email).id,allow:true,
  })).status).toBe(404);
  await page.getByRole('navigation',{name:'Project admin'}).getByRole('button',{name:/^Groups/}).click();
  await page.getByRole('region',{name:'Readers',exact:true}).getByRole('combobox',{name:'Add member to group'}).selectOption({label:email});
  await page.getByRole('region',{name:'Readers',exact:true}).getByRole('button',{name:'Add member'}).click();
  await expect(page.getByRole('region',{name:'Readers',exact:true})).toContainText(email);
  await update('/groups/'+reviewers+'/membership',{user_id,allow:true});
  await page.getByRole('navigation',{name:'Project admin'}).getByRole('button',{name:/^Applications/}).click();
  const app = page.locator('section.card').filter({has:page.getByRole('heading',{name:'Test website',exact:true})});
  await app.getByRole('button',{name:'Remove access',exact:true}).click();
  await expect(app.getByRole('button',{name:'Remove access',exact:true})).toHaveCount(0);
  await expect(app.getByRole('heading',{name:'Group assignments'})).toHaveCount(1);
  await app.getByLabel('Group',{exact:true}).selectOption(readers);
  await app.getByRole('button',{name:'Assign group'}).click();
  await expect(app).toContainText('Group Readers');
  await app.getByRole('button',{name:'Remove group access'}).click();
  await expect(app.getByRole('button',{name:'Remove group access'})).toHaveCount(0);
  await app.getByLabel('Group',{exact:true}).selectOption(readers);
  await app.getByRole('button',{name:'Assign group'}).click();
  await expect(app).toContainText('Group Readers');
  await app.getByLabel('Group',{exact:true}).selectOption(reviewers);
  await app.getByRole('button',{name:'Assign group'}).click();
  await expect(app).toContainText('Group Reviewers');
  await expect(app.getByRole('button',{name:'Remove access',exact:true})).toHaveCount(0);

  const groupOnlyEmail = 'group-only@example.test';
  await page.getByRole('navigation',{name:'Project admin'}).getByRole('button',{name:/^Members & invites/}).click();
  await page.getByRole('button',{name:'Invite members',exact:true}).click();
  await page.getByLabel('Member email addresses',{exact:true}).fill(groupOnlyEmail);
  await page.getByRole('checkbox',{name:'Readers',exact:true}).check();
  await page.getByRole('button',{name:'Generate invitation links'}).click();
  const dialog = page.getByRole('dialog');
  await expect(dialog).toContainText('Readers');
  const invitation = await dialog.getByLabel('Invitation link').inputValue();
  await dialog.getByRole('button',{name:'Done'}).click();
  const noGroupEmail = 'no-group@example.test';
  await page.getByRole('button',{name:'Invite members',exact:true}).click();
  await expect(page.getByRole('checkbox',{name:'Readers',exact:true})).not.toBeChecked();
  await page.getByLabel('Member email addresses',{exact:true}).fill(noGroupEmail);
  await page.getByRole('button',{name:'Generate invitation links'}).click();
  await expect(dialog.getByText('Initial groups', {exact:true})).toHaveCount(0);
  const noGroupInvitation = await dialog.getByLabel('Invitation link').inputValue();
  await dialog.getByRole('button',{name:'Done'}).click();
  const noGroup = await browser.newPage();
  await noGroup.goto(noGroupInvitation);
  await expect(noGroup.getByText(noGroupEmail)).toBeVisible();
  await expect(noGroup.getByText(/Initial groups/)).toHaveCount(0);
  await noGroup.getByLabel('New password',{exact:true}).fill(password);
  await noGroup.getByLabel('Confirm password',{exact:true}).fill(password);
  await noGroup.getByRole('button',{name:'Accept invitation'}).click();
  await expect(noGroup.getByText('No application shortcuts available')).toBeVisible();
  await noGroup.context().close();
  const groupOnly = await browser.newPage();
  await groupOnly.goto(invitation);
  await expect(groupOnly.getByText(/Initial groups.*Readers/)).toBeVisible();
  await groupOnly.getByLabel('New password',{exact:true}).fill(password);
  await groupOnly.getByLabel('Confirm password',{exact:true}).fill(password);
  await groupOnly.getByRole('button',{name:'Accept invitation'}).click();
  await groupOnly.getByRole('link',{name:'Test website'}).click();
  await expect(groupOnly).toHaveURL(new URL(login).origin + '/');
  await groupOnly.context().close();

  const roster = await details(page);
  const grouped = roster.members.find(member => member.email === groupOnlyEmail).id;
  expect(roster.groups.filter(group => group.member_ids.includes(grouped)).map(group => group.id)).toEqual([readers]);
  await page.reload();
  await page.getByRole('navigation',{name:'Project admin'}).getByRole('button',{name:/^Applications/}).click();
  await ensureCardExpanded(app,'Test website');
  await expect(app.getByRole('button',{name:'Remove access',exact:true})).toHaveCount(0);
  await expect(app.getByRole('heading',{name:'Group assignments'})).toHaveCount(1);
  await expect(app.getByText(groupOnlyEmail+' · Group Readers',{exact:true})).toBeVisible();
  await app.getByLabel('Member',{exact:true}).selectOption(user_id);
  await app.getByRole('button',{name:'Assign website',exact:true}).click();
  await expect(app.getByRole('button',{name:'Remove access',exact:true})).toHaveCount(1);
  await expect(app.getByRole('heading',{name:'Group assignments'})).toHaveCount(1);
  await expect(app).toContainText('Direct');
  const ungrouped = (await details(page)).members.find(m => m.email === noGroupEmail).id;
  expect((await details(page)).groups.every(g => !g.member_ids.includes(ungrouped))).toBe(true);
  await update('/grant',{client_id:client.client,user_id:ungrouped,allow:true});
  await page.reload();
  await page.getByRole('navigation',{name:'Project admin'}).getByRole('button',{name:/^Applications/}).click();
  await ensureCardExpanded(app,'Test website');
  await expect(app.getByRole('button',{name:'Remove access',exact:true})).toHaveCount(2);
  await expect(app.getByRole('heading',{name:'Group assignments'})).toHaveCount(1);
  await expect(app.getByRole('heading',{name:'Effective configured access',exact:true})).toHaveCount(1);
  await expect(app.getByRole('button',{name:'Remove group access'})).toHaveCount(2);
  await update('/grant',{client_id:client.client,user_id:ungrouped,allow:false});

  const pending = (await inviteMember(page,'group-pending@example.test',{group_ids:[reviewers]})).url;
  expect((await apiRequest(page,projectAdminApi+'/invite',{
    emails:['wrong-group@example.test'],request_id:randomUUID(),group_ids:[secondReaders],
  })).status).toBe(404);

  // Capture two live codes so one can be exchanged after removing sources,
  // while the other remains unredeemed until after the final revocation.
  async function code() {
    const {result,verifier} = await authRequest({prompt:'none'});
    const issued = new URL(result.headers.get('location')).searchParams.get('code');
    expect(issued).toBeTruthy();
    return {issued,verifier};
  }
  const existing = await code();
  const tokens = await tokenExchange(issuer,client,existing.issued,existing.verifier);
  expect(tokens.status).toBe(200);
  const access = (await tokens.json()).access_token;
  const retained = await code();
  const old = await code();
  await update('/grant',{client_id:client.client,user_id,allow:false});
  expect((await userinfo(issuer,access)).status).toBe(200);
  await update('/groups/'+readers+'/grant',{client_id:client.client,allow:false});
  expect((await userinfo(issuer,access)).status).toBe(200);
  expect((await tokenExchange(issuer,client,retained.issued,retained.verifier)).status).toBe(200);

  await update('/groups/'+reviewers+'/membership',{user_id,allow:false});
  expect((await userinfo(issuer,access)).status).toBe(401);
  await member.goto(issuer + '/account');
  await expect(member.getByRole('heading',{name:'Your applications',exact:true})).toBeVisible();
  await expect(member.getByRole('link',{name:'Test website'})).toHaveCount(0);
  const denied = await authRequest({prompt:'none'});
  expect(new URL(denied.result.headers.get('location')).searchParams.get('error')).toBe('access_denied');
  await update('/groups/'+reviewers+'/membership',{user_id,allow:true});
  expect((await tokenExchange(issuer,client,old.issued,old.verifier)).status).toBe(400);
  expect((await userinfo(issuer,access)).status).toBe(401);
  const restored = await code();
  const restoredTokens = await tokenExchange(issuer,client,restored.issued,restored.verifier);
  expect(restoredTokens.status).toBe(200);
  const restoredAccess = (await restoredTokens.json()).access_token;
  await member.reload();
  await expect(member.getByRole('link',{name:'Test website'})).toBeVisible();

  await update('/grant',{client_id:client.client,user_id,allow:true});
  const racing = await code();
  await Promise.all([
    update('/grant',{client_id:client.client,user_id,allow:false}),
    update('/groups/'+reviewers+'/membership',{user_id,allow:false}),
  ]);
  expect((await userinfo(issuer,restoredAccess)).status).toBe(401);
  await update('/grant',{client_id:client.client,user_id,allow:true});
  expect((await tokenExchange(issuer,client,racing.issued,racing.verifier)).status).toBe(400);
  await update('/groups/'+reviewers+'/delete',{});
  const afterDelete = await details(page);
  expect(afterDelete.groups.some(g => g.id === reviewers)).toBe(false);
  const audit = await checkedRequest(page, projectAdminApi + '/audit');
  expect(audit.events.map(event => event.action)).toEqual(expect.arrayContaining([
    'group.invite_membership_added','group.member_removed','website.group_unassigned','member.invite_cancelled_by_group',
  ]));
  const cancelled = await browser.newPage();
  await cancelled.goto(pending);
  await expect(cancelled.getByRole('alert')).toContainText('was used');
  await cancelled.context().close();
  const sameName = (await details(projectB)).groups.find(g => g.id === secondReaders);
  expect(sameName.name).toBe('Readers');
  await page.reload();
  await page.getByRole('navigation',{name:'Project admin'}).getByRole('button',{name:/^Applications/}).click();
  await ensureCardExpanded(app,'Test website');
  await expect(app.getByRole('button',{name:'Remove access',exact:true})).toHaveCount(1);
  await update('/groups/'+readers+'/grant',{client_id:client.client,allow:true});
  await update('/grant',{client_id:client.client,user_id:grouped,allow:true});
  const groupedAccess=app.locator('.tag').filter({hasText:groupOnlyEmail+' · Group Readers · Direct'});
  for (const disabled of [true,false]) {
    await update('/member/status',{id:grouped,disabled});
    await page.reload();
    await page.getByRole('navigation',{name:'Project admin'}).getByRole('button',{name:/^Applications/}).click();
    await ensureCardExpanded(app,'Test website');
    await expect(groupedAccess).toBeVisible();
    if (disabled) await expect(groupedAccess).toContainText('Unavailable: member disabled');
    else await expect(groupedAccess).not.toContainText('Unavailable: member disabled');
  }
  await update('/grant',{client_id:client.client,user_id:grouped,allow:false});
  await update('/groups/'+readers+'/grant',{client_id:client.client,allow:false});
  await page.reload();
  await page.getByRole('navigation',{name:'Project admin'}).getByRole('button',{name:/^Applications/}).click();
  await ensureCardExpanded(app,'Test website');
  await expect(app.getByRole('button',{name:'Remove access',exact:true})).toHaveCount(1);
}
