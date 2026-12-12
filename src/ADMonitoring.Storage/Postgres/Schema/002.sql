-- 2: angielska wersja tytułu i opisu alertu (panel w dwóch językach)
ALTER TABLE alerts ADD COLUMN title_en text, ADD COLUMN details_en text;
