(function() {
  const shown = e => e.checkVisibility({checkOpacity: true, checkVisibilityCSS: true}) && !e.disabled && !e.closest('[inert]');
  const inputs = Array.from(document.querySelectorAll('input')).slice(0, 512);
  const type = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'type').get;
  return {password: inputs.filter(e => type.call(e) === 'password' && shown(e)).length,
          text: inputs.filter(e => ['text', 'email'].includes(type.call(e)) && shown(e)).length};
})()