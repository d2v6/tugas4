INSERT OR IGNORE INTO products (product_id, name, price) VALUES
    (1, 'Strawberry Cake', 12500),
    (2, 'Chocolate Cake',  15000),
    (3, 'Cheesecake',      18000),
    (4, 'Coffee',           8000),
    (5, 'Croissant',        9500.50);

INSERT OR IGNORE INTO discounts (discount_id, code, percent, fixed_cut) VALUES
    (0, 'NONE',      0,    0),     -- no discount
    (1, 'HEMAT10',   0.10, 0),     -- percentage only
    (2, 'POTONG500', 0,    500),   -- fixed cut only
    (3, 'COMBO',     0.10, 500);   -- both
