import { expect } from '@playwright/test';

export async function exerciseGroupAccess({
  page, member, browser, issuer, login, email, password, client, authRequest, tokenExchange, userinfo, switchProject,
}) {
  const base = '/api/console/projects';
  const consoleRequest = (path, body) => page.evaluate(async ({path,body}) => {
    const csrf = (await (await fetch('/api/console/csrf')).json()).csrf;
    const response = await fetch(path, body === undefined ? {} : {
      method:'POST', headers:{'X-CSRF-Token':csrf,'Content-Type':'application/json'}, body:JSON.stringify(body),
    });
    return {status:response.status, body:response.status === 204 ? null : await response.json()};
  },{path,body});
  const {projects} = (await consoleRequest(base)).body;
  const project = projects.find(p => p.name === 'Personal').id;
  const second = projects.find(p => p.name === 'Second').id;
  const details = async id => (await consoleRequest(base+'/'+id)).body;
  const update = async (path,body) => expect((await consoleRequest(base+'/'+project+path,body)).status).toBe(204);
  const group = async name => {
    await page.getByRole('navigation',{name:'Console navigation'}).getByRole('button',{name:/^Groups/}).click();
    await page.getByLabel('Create a group',{exact:true}).fill(name);
    await page.getByRole('button',{name:'Create group',exact:true}).click();
    await expect(page.getByRole('heading',{name,exact:true})).toBeVisible();
  };

  await group('Readers');
  await group('Reviewers');
  const firstDetails = await details(project);
  const readers = firstDetails.groups.find(g => g.name === 'Readers').id;
  const reviewers = firstDetails.groups.find(g => g.name === 'Reviewers').id;
  const user_id = firstDetails.members.find(m => m.email === email).id;
  await switchProject(page,'Second');
  await group('Readers');
  const secondDetails = await details(second);
  const secondReaders = secondDetails.groups.find(g => g.name === 'Readers').id;
  expect(secondReaders).not.toBe(readers);
  expect((await consoleRequest(base+'/'+second+'/groups/'+readers+'/membership',{
    user_id:secondDetails.members.find(m => m.email === email).id,allow:true,
  })).status).toBe(404);
  await switchProject(page,'Personal');
  await page.getByRole('navigation',{name:'Console navigation'}).getByRole('button',{name:/^Groups/}).click();
  await page.getByRole('region',{name:'Readers',exact:true}).getByRole('button',{name:'Add member'}).click();
  await expect(page.getByRole('region',{name:'Readers',exact:true})).toContainText(email);
  await update('/groups/'+reviewers+'/membership',{user_id,allow:true});
  await page.getByRole('navigation',{name:'Console navigation'}).getByRole('button',{name:/^Applications/}).click();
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
  await page.getByRole('navigation',{name:'Console navigation'}).getByRole('button',{name:/^Members & invites/}).click();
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
  await expect(noGroup.getByText('There are no websites assigned to your account yet.')).toBeVisible();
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

  const roster = await details(project);
  const grouped = roster.members.find(member => member.email === groupOnlyEmail).id;
  expect(roster.groups.filter(group => group.member_ids.includes(grouped)).map(group => group.id)).toEqual([readers]);
  await switchProject(page,'Second');
  await switchProject(page,'Personal');
  await page.getByRole('navigation',{name:'Console navigation'}).getByRole('button',{name:/^Applications/}).click();
  await expect(app.getByRole('button',{name:'Remove access',exact:true})).toHaveCount(0);
  await expect(app.getByRole('heading',{name:'Group assignments'})).toHaveCount(1);
  await expect(app.getByText(groupOnlyEmail+' · Group Readers',{exact:true})).toBeVisible();
  await app.getByLabel('Member',{exact:true}).selectOption(user_id);
  await app.getByRole('button',{name:'Assign website',exact:true}).click();
  await expect(app.getByRole('button',{name:'Remove access',exact:true})).toHaveCount(1);
  await expect(app.getByRole('heading',{name:'Group assignments'})).toHaveCount(1);
  await expect(app).toContainText('Direct');
  const ungrouped = (await details(project)).members.find(m => m.email === noGroupEmail).id;
  expect((await details(project)).groups.every(g => !g.member_ids.includes(ungrouped))).toBe(true);
  await update('/grant',{client_id:client.client,user_id:ungrouped,allow:true});
  await switchProject(page,'Second');
  await switchProject(page,'Personal');
  await page.getByRole('navigation',{name:'Console navigation'}).getByRole('button',{name:/^Applications/}).click();
  await expect(app.getByRole('button',{name:'Remove access',exact:true})).toHaveCount(2);
  await expect(app.getByRole('heading',{name:'Group assignments'})).toHaveCount(1);
  await expect(app.getByRole('heading',{name:'Effective configured access',exact:true})).toHaveCount(1);
  await expect(app.getByRole('button',{name:'Remove group access'})).toHaveCount(2);
  await update('/grant',{client_id:client.client,user_id:ungrouped,allow:false});

  const pending = (await consoleRequest(base+'/'+project+'/invite',{
    email:'group-pending@example.test',group_ids:[reviewers],
  })).body.url;
  expect((await consoleRequest(base+'/'+project+'/invite',{
    email:'wrong-group@example.test',group_ids:[secondReaders],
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
  const afterDelete = await details(project);
  expect(afterDelete.groups.some(g => g.id === reviewers)).toBe(false);
  expect(afterDelete.events.map(event => event.action)).toEqual(expect.arrayContaining([
    'group.invite_membership_added','group.member_removed','website.group_unassigned','member.invite_cancelled_by_group',
  ]));
  const cancelled = await browser.newPage();
  await cancelled.goto(pending);
  await expect(cancelled.getByRole('alert')).toContainText('was used');
  await cancelled.context().close();
  const sameName = (await details(second)).groups.find(g => g.id === secondReaders);
  expect(sameName.name).toBe('Readers');
  await switchProject(page,'Second');
  await switchProject(page,'Personal');
  await page.getByRole('navigation',{name:'Console navigation'}).getByRole('button',{name:/^Applications/}).click();
  await expect(app.getByRole('button',{name:'Remove access',exact:true})).toHaveCount(1);
  await update('/groups/'+readers+'/grant',{client_id:client.client,allow:true});
  await update('/grant',{client_id:client.client,user_id:grouped,allow:true});
  const groupedAccess=app.locator('.tag').filter({hasText:groupOnlyEmail+' · Group Readers · Direct'});
  for (const disabled of [true,false]) {
    await update('/member/status',{id:grouped,disabled});
    await switchProject(page,'Second');
    await switchProject(page,'Personal');
    await page.getByRole('navigation',{name:'Console navigation'}).getByRole('button',{name:/^Applications/}).click();
    await expect(groupedAccess).toBeVisible();
    if (disabled) await expect(groupedAccess).toContainText('Unavailable: member disabled');
    else await expect(groupedAccess).not.toContainText('Unavailable: member disabled');
  }
  await update('/grant',{client_id:client.client,user_id:grouped,allow:false});
  await update('/groups/'+readers+'/grant',{client_id:client.client,allow:false});
  await switchProject(page,'Second');
  await switchProject(page,'Personal');
  await page.getByRole('navigation',{name:'Console navigation'}).getByRole('button',{name:/^Applications/}).click();
  await expect(app.getByRole('button',{name:'Remove access',exact:true})).toHaveCount(1);
}
