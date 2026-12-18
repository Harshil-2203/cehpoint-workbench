(() => {
  document.querySelectorAll(".evidence-caption-edit").forEach((button) => {
    button.addEventListener("click", () => {
      const form = document.getElementById(button.getAttribute("aria-controls"));
      if (!form) return;
      const opening = form.hidden;
      form.hidden = !opening;
      button.setAttribute("aria-expanded", String(opening));
      if (opening) form.querySelector("input[name='caption']")?.focus();
    });
  });

  const picker = document.getElementById("evidence_files");
  const captions = document.getElementById("evidence-caption-fields");
  if (!picker || !captions) return;

  picker.addEventListener("change", () => {
    captions.replaceChildren();
    Array.from(picker.files).forEach((file, index) => {
      const row = document.createElement("div");
      const label = document.createElement("label");
      const input = document.createElement("input");
      const id = `evidence-caption-${index}`;
      label.htmlFor = id;
      label.textContent = `Description for ${file.name}`;
      input.id = id;
      input.name = "evidence_captions";
      input.type = "text";
      input.maxLength = 300;
      input.placeholder = "What does this evidence show?";
      row.append(label, input);
      captions.append(row);
    });
  });
})();
