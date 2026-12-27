const SORTS = ['id', 'name'];

export function list(sort: string) {
  if (!SORTS.includes(sort)) throw new Error('ordem inválida');
  const text = 'SELECT id FROM items ORDER BY ' + sort;
  return db.query(text);
}
