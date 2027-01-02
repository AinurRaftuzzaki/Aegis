import { expect, test } from '@playwright/test';

test.describe('Aegis Zero-Knowledge E2E Flow', () => {
  test('displays educational disclaimer on home page', async ({ page }) => {
    await page.goto('/');
    await expect(page.getByRole('heading', { name: 'Aegis' })).toBeVisible();
    await expect(page.getByRole('note')).toContainText('belum diaudit keamanannya');
    await expect(page.getByRole('link', { name: 'Masuk ke Vault' })).toBeVisible();
    await expect(page.getByRole('link', { name: 'Buat Akun Baru' })).toBeVisible();
  });

  test('registers, stores zero keys in web storage, performs vault CRUD, locks, and re-logins', async ({
    page,
  }) => {
    const email = `e2e-${Date.now()}@aegis.local`;
    const masterPassword = 'CorrectHorseBatteryStaple2027!';

    // 1. Register
    await page.goto('/register');
    await page.getByLabel('Email').fill(email);
    await page.getByLabel('Master Password', { exact: true }).fill(masterPassword);
    await page.getByLabel('Konfirmasi Master Password').fill(masterPassword);
    await page.getByRole('button', { name: /Daftar & Buat Vault/i }).click();

    await page.waitForURL('**/vault');
    await expect(page.getByRole('heading', { name: email })).toBeVisible();

    // 2. Verify no keys or master password are stored in localStorage or sessionStorage
    const storageDump = await page.evaluate(() => ({
      local: Object.keys(window.localStorage),
      session: Object.keys(window.sessionStorage),
    }));
    expect(storageDump.local).toEqual([]);
    expect(storageDump.session).toEqual([]);

    // 3. Add a vault entry
    await page.getByRole('button', { name: '+ Tambah Entri' }).click();
    await page.getByLabel('Judul *').fill('GitHub E2E');
    await page.getByLabel('Username / Email *').fill('alice@example.com');
    await page.getByLabel('Password *').fill('Entry!Secret#2027');
    await page.getByLabel('URL').fill('https://github.com');
    await page.getByLabel('Tag (pisahkan dengan koma)').fill('dev, e2e');
    await page.getByRole('button', { name: 'Tambah Entri', exact: true }).click();

    await expect(page.getByRole('heading', { name: 'GitHub E2E' })).toBeVisible();
    await expect(page.getByText('Versi Sync v2')).toBeVisible();

    // 4. Edit the entry
    await page.getByRole('button', { name: 'Ubah' }).click();
    await page.getByLabel('Judul *').fill('GitHub Updated');
    await page.getByRole('button', { name: 'Simpan Perubahan' }).click();

    await expect(page.getByRole('heading', { name: 'GitHub Updated' })).toBeVisible();
    await expect(page.getByText('Versi Sync v3')).toBeVisible();

    // 5. Search filters entries client-side
    await page.getByLabel('Cari entri vault').fill('nonexistent-query');
    await expect(page.getByRole('heading', { name: 'GitHub Updated' })).toBeHidden();
    await page.getByLabel('Cari entri vault').fill('GitHub Updated');
    await expect(page.getByRole('heading', { name: 'GitHub Updated' })).toBeVisible();

    // 6. Manual Lock clears in-memory key
    await page.getByRole('button', { name: 'Kunci Vault' }).click();
    await expect(page.getByRole('heading', { name: 'Vault Terkunci' })).toBeVisible();

    // 7. Re-login decrypts persisted vault from server
    await page.goto('/login');
    await page.getByLabel('Email').fill(email);
    await page.getByLabel('Master Password').fill(masterPassword);
    await page.getByRole('button', { name: 'Buka Vault' }).click();

    await page.waitForURL('**/vault');
    await expect(page.getByRole('heading', { name: 'GitHub Updated' })).toBeVisible();
  });
});
