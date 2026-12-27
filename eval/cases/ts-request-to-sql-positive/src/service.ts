export function list(sort: string) {
  const text = 'SELECT id FROM items ORDER BY ' + sort;
  return db.query(text);
}
