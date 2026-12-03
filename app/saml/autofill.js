// One step of filling in an identity provider's login page for the user.
//
// The app runs this every second as the body of a function of `args`, in a
// JavaScript world of its own: the page sees its fields change and its
// buttons clicked, but never this code or the arguments. `args` holds:
//
//   hosts     the identity provider hosts where filling in is allowed
//   username  the account, or ""
//   password  its password, or ""
//   submit    whether a step may be submitted now
//
// It answers {state, detail}:
//
//   "foreign"    not one of the hosts, or not https: nothing was touched
//   "error"      the page shows an error: never fill in or submit again,
//                so that a wrong password is only ever sent once
//   "submitted"  a step was submitted
//   "approve"    the page waits for the user to approve the sign-in on
//                their phone; detail is the number to type there, if any
//   "idle"       nothing to do here
//
// The rules: fill in only fields that are visible and empty; submit a step
// when something was filled in, when a filled-in password is waiting, or on
// the "stay signed in?" page; tick the "don't ask again" boxes; and never
// switch to another way of signing in, so that a push approval stays the
// way the user signs in.

const location = window.location;
if (location.protocol !== 'https:' || !args.hosts.includes(location.hostname.toLowerCase()))
    return {state: 'foreign'};

const USERNAME = [
    'input[type=email]', 'input[name=loginfmt]', 'input[name=login]', 'input[name=username]',
    'input[name=user]', 'input[id=username]', 'input[id=Username]', 'input[id=userInput]',
    'input[autocomplete=username]',
];
const PASSWORD = ['input[name=passwd]', 'input[type=password]'];
const SUBMIT = [
    'input[data-report-event=Signin_Submit]', 'input[id=idSIButton9]', 'input[type=submit]',
    'button[type=submit]',
];
// "stay signed in" and the two "don't ask again for N days" of the MFA pages
const KEEP = [
    'input[id=KmsiCheckboxField]', 'input[id=idChkBx_SAOTCC_TD]', 'input[id=idChkBx_SAOTCAS_TD]',
    'input[name=DontShowAgain]',
];
const ERRORS = ['[id=passwordError]', '[id=usernameError]', 'div[role=alert]'];
const NUMBER = ['[id=idRichContext_DisplaySign]'];
const STAY_SIGNED_IN = /stay signed in\?|continuar conectado\?|manter.{0,10}conectado\?/i;
const APPROVE = new RegExp([
    'approve (the |your )?sign.?in request', 'enter the number', 'number matching',
    'check your .{0,40}app', 'aprovar (a )?solicitação de entrada', 'insira o número',
    'digite o número', 'verifique (o |seu )?aplicativo',
].join('|'), 'i');

const visible = (el) => {
    if (!el || el.disabled)
        return false;
    const style = window.getComputedStyle(el);
    if (style.visibility === 'hidden' || style.display === 'none')
        return false;
    return el.getClientRects().length > 0;
};

const find = (selectors) => {
    for (const selector of selectors) {
        for (const el of document.querySelectorAll(selector)) {
            if (visible(el))
                return el;
        }
    }
    return null;
};

// as typing does: frameworks listen for these events, not for the value
const fill = (el, value) => {
    el.focus();
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(el, value);
    el.dispatchEvent(new Event('input', {bubbles: true}));
    el.dispatchEvent(new Event('change', {bubbles: true}));
};

const error = find(ERRORS);
if (error && error.innerText.trim())
    return {state: 'error', detail: error.innerText.trim().slice(0, 300)};

let filled = false;
const user = find(USERNAME);
if (user && !user.value && args.username) {
    fill(user, args.username);
    filled = true;
}
// the password may be on the same page as the account, already rendered
const password = find(PASSWORD);
if (password && !password.value && args.password) {
    fill(password, args.password);
    filled = true;
}

for (const selector of KEEP) {
    const box = find([selector]);
    if (box && box.type === 'checkbox' && !box.checked)
        box.click();
}

const text = document.body ? document.body.innerText : '';
const staySignedIn = find(['input[id=KmsiCheckboxField]']) !== null || STAY_SIGNED_IN.test(text);
const waiting = password !== null && password.value !== '';
if (args.submit && (filled || waiting || staySignedIn)) {
    const button = find(SUBMIT);
    if (button) {
        button.click();
        return {state: 'submitted'};
    }
}

const number = find(NUMBER);
if (number || APPROVE.test(text))
    return {state: 'approve', detail: number ? number.innerText.trim().slice(0, 10) : ''};
return {state: 'idle'};
