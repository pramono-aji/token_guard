const form = document.getElementById("consent-form");
const feedback = document.getElementById("submit-feedback");

form?.addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = event.submitter;
  if (!button) return;

  const body = new URLSearchParams(new FormData(form));
  body.set("decision", button.value);
  feedback.hidden = true;
  form.querySelectorAll("button").forEach((item) => { item.disabled = true; });

  try {
    const response = await fetch("/consent", {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Accept: "application/json",
      },
      body,
    });
    const result = await response.json();
    if (!response.ok || typeof result.redirect_url !== "string") throw new Error();
    window.location.assign(result.redirect_url);
  } catch {
    feedback.textContent = "Could not submit your choice. Reload this page and try again.";
    feedback.hidden = false;
    form.querySelectorAll("button").forEach((item) => { item.disabled = false; });
  }
});
