export const page = (name: string) => DOMPurify.sanitize(`<p>${name}</p>`);
