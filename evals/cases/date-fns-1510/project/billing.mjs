import { addMonths } from 'date-fns';
// Next billing date: one calendar month after the start date (stored as UTC midnight).
export const nextBilling = (iso) => addMonths(new Date(iso), 1).toISOString();
