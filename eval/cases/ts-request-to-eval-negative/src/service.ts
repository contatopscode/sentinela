const FORMULAS = { dobro: (value: number) => value * 2 };

export function compute(name: string) {
  return FORMULAS[name]?.(2);
}
