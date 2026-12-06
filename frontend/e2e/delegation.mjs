import {expect} from '@playwright/test';
import {randomUUID} from 'node:crypto';
import {
  apiRequest,checkedRequest,chooseLanguage,claimProjectInvitation,instanceNavigation,instanceProjects,
  loginProjectAdmin,openInstanceProject,projectAdminApi,projectNavigation,
} from './console-ui.mjs';
import {admin,rp,secondary} from './network.mjs';

const projectName='Northstar Workspace';
const firstAdmin='northstar-admin@example.test';
const memberEmail='northstar-member@example.test';
const extraAdmin='northstar-coadmin@example.test';
const instancePeer='instance-peer@example.test';
const projectPassword='synthetic Northstar project password';
const recoveredPassword='synthetic Northstar recovered password';

const button=(scope,name)=>scope.getByRole('button',{name,exact:true});
const dialog=(page,name)=>page.getByRole('dialog',{name,exact:true});
const row=(page,email)=>page.getByRole('listitem').filter({hasText:email});
const workspace=projectAdminApi+'/workspace';

async function changeRole(page,address,action,shot) {
  await button(row(page,address),action).click();
  const confirmation=dialog(page,action);
  await expect(confirmation.getByText(address,{exact:true})).toBeVisible();
  if (shot) await shot(page,'project-make-admin');
  await button(confirmation,action).click();
  await expect(confirmation).toHaveCount(0);
}

async function stepUp(page,ageRecords,method,shot) {
  const {current_session_id:session}=await checkedRequest(page,workspace);
  ageRecords("UPDATE project_sessions SET authenticated_at=clock_timestamp()-interval '11 minutes' WHERE id='"+session+"'");
  await projectNavigation(page).getByRole('button',{name:'Applications',exact:true}).click();
  await button(page.locator('.page-header, .empty-state'),'Add application').click();
  const editor=dialog(page,'Add application');
  const name={passkey:'Research Library',password:'Northstar Library',retry:'Archive Library'}[method];
  if (method==='retry') await page.evaluate(()=>{
    const get=navigator.credentials.get.bind(navigator.credentials);
    navigator.credentials.get=options=>{
      navigator.credentials.get=get;
      window.stepUpDismissed=true;
      return Promise.reject(new DOMException('Dismissed','NotAllowedError'));
    };
  });
  await editor.getByLabel('Application name',{exact:true}).fill(name);
  await editor.getByLabel('Redirect URI 1',{exact:true}).fill(rp+'/auth/'+method+'/callback');
  await editor.getByLabel('Launch URL (optional)',{exact:true}).fill(rp+'/auth/login');
  const refused=page.waitForResponse(response=>response.url()===secondary+projectAdminApi+'/applications' &&
    response.request().method()==='POST' && !response.ok());
  const confirmed=page.waitForResponse(response=>response.url().startsWith(secondary+'/api/project/') &&
    (response.url().endsWith('/reauthenticate') || response.url().endsWith('/passkeys/assert/finish')) &&
    response.request().method()==='POST');
  await button(editor,'Add application').click();
  expect(await (await refused).json()).toMatchObject({error:'recent_login_required'});
  const reauth=dialog(page,'Confirm your identity');
  if (method==='password') {
    await expect(reauth.getByRole('button',{name:/waiting for.*passkey/i})).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(reauth).toHaveCount(0);
    await expect(editor.getByLabel('Application name',{exact:true})).toHaveValue(name);
    await expect(editor.getByLabel('Redirect URI 1',{exact:true})).toHaveValue(rp+'/auth/'+method+'/callback');
    await expect(editor.getByLabel('Launch URL (optional)',{exact:true})).toHaveValue(rp+'/auth/login');
    await expect(editor.getByRole('alert')).toHaveCount(0);
  }
  if (method==='password') {
    await button(editor,'Add application').click();
    await expect(reauth.getByRole('button',{name:/waiting for.*passkey/i})).toBeVisible();
    await shot?.(page,'project-step-up');
    if (process.env.SIGNSTEAD_PASSKEY_SHOTS) {
      await page.screenshot({path:process.env.SIGNSTEAD_PASSKEY_SHOTS+'/passkey-step-up.png',animations:'disabled'});
    }
    await reauth.getByLabel('Current password',{exact:true}).fill(projectPassword);
    await button(reauth,'Confirm password').click();
  } else if (method==='retry') {
    await expect.poll(()=>page.evaluate(()=>window.stepUpDismissed)).toBe(true);
    await expect(reauth.getByRole('alert')).toHaveCount(0);
    const retry=button(reauth,'Confirm with a passkey');
    await expect(retry).toBeEnabled();
    if (process.env.SIGNSTEAD_PASSKEY_SHOTS) {
      await page.screenshot({path:process.env.SIGNSTEAD_PASSKEY_SHOTS+'/passkey-step-up-retry.png',animations:'disabled'});
    }
    await retry.click();
  }
  expect((await confirmed).ok()).toBe(true);
  await expect(reauth).toHaveCount(0);
  await expect(dialog(page,'Client credentials')).toHaveCount(0);
  const card=page.getByRole('region',{name,exact:true});
  await expect(card.getByRole('button',{name:'Show',exact:true})).toBeVisible();
  await expect(card.getByRole('button',{name:'Copy secret',exact:true})).toBeVisible();
}

export async function exerciseDelegation({operator,browser,operatorEmail,consolePassword,ageRecords,shot,observe}) {
  const peer=await browser.newPage();
  const member=await browser.newPage();
  const adminPages=[];
  const ensureObserved=page=>{observe?.(page);return page;};
  peer.setDefaultTimeout(12_000);
  ensureObserved(peer);
  member.setDefaultTimeout(12_000);
  ensureObserved(member);

  try {
    await instanceNavigation(operator).getByRole('button',{name:'Projects',exact:true}).click();
    await expect(instanceNavigation(operator).getByRole('button')).toHaveText([
      'Projects','Administrators','Instance events','Account security',
    ]);
    await shot?.(operator,'instance-projects-en',{sidebar:true});
    if (shot) {
      await chooseLanguage(operator,'简体中文');
      await shot(operator,'instance-projects-zh',{sidebar:true});
      await chooseLanguage(operator,'English');
    }
    await button(operator,'New project').click();
    const create=dialog(operator,'Create project');
    await create.getByLabel('Project name',{exact:true}).fill(projectName);
    await create.getByLabel('Login domain',{exact:true}).fill(new URL(secondary).hostname);
    const initial=create.getByRole('checkbox',{name:'Issue initial project admin invitation upon activation'});
    await expect(initial).toBeChecked();
    await expect(create.getByLabel('Administrator email',{exact:true})).toHaveValue(operatorEmail);
    await create.getByRole('checkbox',{name:/I control this domain/}).check();
    await shot?.(operator,'instance-create-project');
    await create.getByLabel('Administrator email',{exact:true}).fill(firstAdmin);
    await button(create,'Create project').click();
    const delivery=dialog(operator,'Project administrator invitation');
    const activation=delivery.getByRole('link',{name:'Open activation link',exact:true});
    await expect(activation).toBeVisible({timeout:30_000});
    const invitation=await delivery.getByLabel('Invitation link',{exact:true}).inputValue();
    expect(await activation.getAttribute('href')).toBe(invitation);
    expect(new URL(invitation).origin).toBe(secondary);
    await shot?.(operator,'instance-initial-admin-delivery');
    const next=operator.waitForEvent('popup');
    await activation.click();
    const owner=ensureObserved(await next);
    adminPages.push(owner);
    owner.setDefaultTimeout(12_000);
    await expect(owner.getByText('Project admin',{exact:true})).toBeVisible();
    await shot?.(owner,'project-admin-invite');
    await operator.bringToFront();
    await button(delivery,'Done').click();
    await expect(operator.getByText('No active project administrator',{exact:true})).toBeVisible();
    await shot?.(operator,'instance-project-no-admin',{target:operator.getByText('No active project administrator',{exact:true})});
    await owner.bringToFront();
    await owner.getByLabel('New password',{exact:true}).fill(projectPassword);
    await owner.getByLabel('Confirm password',{exact:true}).fill(projectPassword);
    await button(owner,'Accept invitation').click();
    await expect(owner).toHaveURL(secondary+'/admin');
    await expect(owner.getByRole('heading',{name:projectName,exact:true})).toBeVisible();
    await shot?.(owner,'project-overview',{sidebar:true});
    await owner.getByRole('link',{name:/My apps/}).click();
    await expect(owner).toHaveURL(secondary+'/account');
    await expect(owner.getByRole('link',{name:'Manage project',exact:true})).toBeVisible();
    await shot?.(owner,'project-account-admin');
    await owner.getByRole('link',{name:'Manage project',exact:true}).click();
    await expect(owner).toHaveURL(secondary+'/admin');

    await operator.bringToFront();
    await button(operator,'Refresh domain status').click();
    await expect(operator.getByText('No active project administrator',{exact:true})).toHaveCount(0);
    await expect(operator.getByRole('link',{name:'Open project admin',exact:true})).toHaveAttribute('href',secondary+'/admin');
    await expect(operator.getByRole('heading',{name:'Access & application summary',exact:true})).toBeVisible();
    await shot?.(operator,'instance-project-infrastructure',{
      target:operator.getByRole('heading',{name:'Project administrators & emergency access',exact:true}),
    });

    await owner.bringToFront();
    await projectNavigation(owner).getByRole('button',{name:'Members & invites',exact:true}).click();
    const self=row(owner,firstAdmin);
    await expect(self.getByText('Admin',{exact:true})).toBeVisible();
    await expect(self.getByText('You',{exact:true})).toBeVisible();
    await expect(self.getByText(/This is the only active project administrator/)).toBeVisible();
    await expect(button(self,'Change to member')).toBeDisabled();
    await expect(button(self,'Disable member')).toBeDisabled();
    await button(owner,'Invite members').click();
    const inviteForm=dialog(owner,'Invite members');
    await inviteForm.getByLabel('Member email addresses',{exact:true}).fill(memberEmail);
    await expect(inviteForm.getByLabel('Role',{exact:true})).toHaveValue('member');
    await shot?.(owner,'project-invite-members');
    await button(inviteForm,'Generate invitation links').click();
    const memberDelivery=owner.getByRole('dialog');
    const memberLink=await memberDelivery.getByLabel('Invitation link',{exact:true}).inputValue();
    await button(memberDelivery,'Done').click();
    await claimProjectInvitation(member,memberLink,projectPassword);
    await expect(member.getByRole('link',{name:'Manage project',exact:true})).toHaveCount(0);
    await shot?.(member,'project-account-member');
    await member.goto(secondary+'/admin');
    await expect(member).toHaveURL(secondary+'/account');
    expect((await apiRequest(member,workspace)).status).toBe(403);
    expect((await apiRequest(member,projectAdminApi+'/groups',{name:'Blocked change'})).status).toBe(403);
    await owner.bringToFront();
    await owner.evaluate(()=>window.dispatchEvent(new Event('focus')));
    await expect(row(owner,memberEmail).getByText('Member',{exact:true})).toBeVisible();
    await shot?.(owner,'project-members');
    await changeRole(owner,memberEmail,'Make admin',shot);
    await expect(button(self,'Change to member')).toBeEnabled();

    await loginProjectAdmin(member,secondary,memberEmail,projectPassword);
    await projectNavigation(member).getByRole('button',{name:'Members & invites',exact:true}).click();
    await expect(button(row(member,firstAdmin),'Disable member')).toBeEnabled();
    const {url:coadminLink}=await checkedRequest(owner,projectAdminApi+'/invite',{email:extraAdmin,role:'admin'});
    await claimProjectInvitation(peer,coadminLink,projectPassword,{admin:true});
    await projectNavigation(peer).getByRole('button',{name:'Members & invites',exact:true}).click();
    await changeRole(peer,memberEmail,'Change to member');
    await member.bringToFront();
    await member.evaluate(()=>window.dispatchEvent(new Event('focus')));
    await expect(member.getByText('Project admin access changed',{exact:true})).toBeVisible();

    await owner.bringToFront();
    await owner.getByRole('link',{name:'Account security',exact:true}).click();
    const cdp=await owner.context().newCDPSession(owner);
    await cdp.send('WebAuthn.enable');
    const {authenticatorId}=await cdp.send('WebAuthn.addVirtualAuthenticator',{options:{
      protocol:'ctap2',ctap2Version:'ctap2_1',transport:'internal',hasResidentKey:true,
      hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true,
    }});
    await owner.getByLabel('New passkey name',{exact:true}).fill('Northstar security key');
    await button(owner,'Add passkey').click();
    await expect(owner.getByText('Northstar security key',{exact:true})).toBeVisible();
    await owner.goto(secondary+'/admin');
    await cdp.send('WebAuthn.setAutomaticPresenceSimulation',{authenticatorId,enabled:false});
    await stepUp(owner,ageRecords,'password',shot);
    await cdp.send('WebAuthn.setAutomaticPresenceSimulation',{authenticatorId,enabled:true});
    await stepUp(owner,ageRecords,'passkey');
    await stepUp(owner,ageRecords,'retry');
    await owner.addInitScript(()=>{ PublicKeyCredential.isConditionalMediationAvailable=async()=>false; });
    await owner.locator('.language-menu-trigger').click();
    await shot?.(owner,'project-language-menu');
    await owner.keyboard.press('Escape');
    await owner.goto(secondary+'/account');
    await button(owner,'Sign out').click();
    await expect(owner).toHaveURL(secondary+'/login');

    await operator.bringToFront();
    await openInstanceProject(operator,projectName);
    const emergency=row(operator,firstAdmin);
    await button(emergency,'Emergency password recovery').click();
    await button(dialog(operator,'Emergency password recovery'),'Generate recovery link').click();
    const recovery=dialog(operator,'Emergency password recovery');
    const recoveryUrl=await recovery.getByLabel('Recovery link',{exact:true}).inputValue();
    expect(new URL(recoveryUrl).origin+new URL(recoveryUrl).pathname).toBe(secondary+'/recover');
    await button(recovery,'Done').click();
    await owner.goto(recoveryUrl);
    await owner.getByLabel('New password',{exact:true}).fill(recoveredPassword);
    await owner.getByLabel('Confirm new password',{exact:true}).fill(recoveredPassword);
    await button(owner,'Reset password').click();
    await expect(owner).toHaveURL(secondary+'/account');
    await owner.getByRole('link',{name:'Manage project',exact:true}).click();
    await expect(owner).toHaveURL(secondary+'/admin');
    await projectNavigation(owner).getByRole('button',{name:'Members & invites',exact:true}).click();
    const returnToAccount=owner.waitForRequest(request=>request.isNavigationRequest() && request.url()===secondary+'/account');
    await changeRole(owner,firstAdmin,'Change to member');
    await returnToAccount;
    await expect(owner).toHaveURL(secondary+'/login');
    await owner.getByLabel('Email',{exact:true}).fill(firstAdmin);
    await owner.getByLabel('Password',{exact:true}).fill(recoveredPassword);
    await button(owner,'Sign in').click();
    await expect(owner).toHaveURL(secondary+'/account');
    await expect(owner.getByRole('link',{name:'Manage project',exact:true})).toHaveCount(0);

    await instanceNavigation(operator).getByRole('button',{name:'Account security',exact:true}).click();
    const consoleDevice=await operator.context().newCDPSession(operator);
    await consoleDevice.send('WebAuthn.enable');
    await consoleDevice.send('WebAuthn.addVirtualAuthenticator',{options:{
      protocol:'ctap2',transport:'internal',hasResidentKey:true,
      hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true,
    }});
    await operator.getByLabel('New passkey name',{exact:true}).fill('Console security key');
    await button(operator,'Add passkey').click();
    await expect(operator.getByText('Console security key',{exact:true})).toBeVisible();
    const {current_session_id:consoleSession}=await checkedRequest(operator,instanceProjects);
    ageRecords("UPDATE console_sessions SET authenticated_at=clock_timestamp()-interval '11 minutes' WHERE id='"+consoleSession+"'");
    await instanceNavigation(operator).getByRole('button',{name:'Administrators',exact:true}).click();
    await expect(operator.getByRole('heading',{name:'Administrators',exact:true})).toBeVisible();
    await expect(operator.getByText(firstAdmin,{exact:true})).toHaveCount(0);
    await expect(operator.getByText(extraAdmin,{exact:true})).toHaveCount(0);
    await expect(operator.getByRole('checkbox')).toHaveCount(0);
    await operator.getByLabel('Administrator email',{exact:true}).fill(instancePeer);
    const consoleConfirmed=operator.waitForResponse(response=>response.url().endsWith('/passkeys/assert/finish') && response.status()===204);
    await button(operator,'Generate invitation links').click();
    await consoleConfirmed;
    const instanceInvite=dialog(operator,'Administrator invitation');
    const peerLink=await instanceInvite.getByLabel('Invitation link',{exact:true}).inputValue();
    await button(instanceInvite,'Done').click();
    await peer.goto(peerLink);
    await expect(peer.getByText('Instance administrator',{exact:true})).toBeVisible();
    await peer.getByLabel('New password',{exact:true}).fill(consolePassword);
    await peer.getByLabel('Confirm password',{exact:true}).fill(consolePassword);
    await button(peer,'Accept administrator invitation').click();
    await expect(peer).toHaveURL(admin+'/console');
    await operator.bringToFront();
    await button(instanceNavigation(operator),'Projects').click();
    await button(instanceNavigation(operator),'Administrators').click();
    const instanceRow=row(operator,instancePeer);
    await button(instanceRow,'Disable administrator').click();
    await expect(button(instanceRow,'Enable administrator')).toBeVisible();
    await button(instanceRow,'Enable administrator').click();
    await expect(button(instanceRow,'Disable administrator')).toBeVisible();
    await shot?.(operator,'instance-administrators');

    const {projects}=await checkedRequest(operator,instanceProjects);
    expect(projects.find(item=>item.name===projectName).active_admin_count).toBe(1);
    const {users}=await checkedRequest(operator,'/api/console/administrators');
    expect(users.map(user=>user.email).sort()).toEqual([operatorEmail,instancePeer].sort());
  } finally {
    await Promise.all([peer.context().close(),member.context().close(),...adminPages.map(page=>page.close())]);
  }
}
