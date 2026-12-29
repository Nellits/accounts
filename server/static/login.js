const form = document.getElementById("sign-in");
const button = form.querySelector('button[type="submit"]');
const label = button.textContent;

function resetSubmit() {
  button.disabled = false;
  button.textContent = label;
}

form.addEventListener("submit", (event) => {
  if (button.disabled) {
    event.preventDefault();
    return;
  }
  button.disabled = true;
  button.textContent = "Signing in…";
  // Allow another attempt if navigation is cancelled.
  window.setTimeout(resetSubmit, 15000);
});
window.addEventListener("pageshow", resetSubmit);
