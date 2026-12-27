export function create(input: unknown) {
  return store.save(itemSchema.parse(input));
}
