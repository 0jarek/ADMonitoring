-- 2: angielska wersja tytułu i opisu alertu (panel w dwóch językach)
ALTER TABLE alerts ADD title_en nvarchar(max) NULL, details_en nvarchar(max) NULL;
