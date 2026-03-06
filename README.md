# OMSIAddonStore

Bootstrap-based digital storefront for OMSI addons with:

- Stripe Checkout integration
- Download links shown immediately after successful payment
- Customer registration, login and purchase dashboard
- Admin panel for products, users and orders
- SQLite persistence for a simple local deployment

## Stack

- Node.js + Express
- EJS server-rendered views
- Bootstrap 5 UI
- SQLite with better-sqlite3
- Stripe Checkout + webhook support

## Quick Start

1. Install dependencies:

	```bash
	npm install
	```

2. Copy the environment file and set your Stripe keys:

	```bash
	cp .env.example .env
	```

3. Start the server:

	```bash
	npm run dev
	```

4. Open `http://localhost:3000`.

The app auto-seeds:

- an admin user from `ADMIN_EMAIL` and `ADMIN_PASSWORD`
- three sample OMSI addon products

## Stripe Setup

Required environment variables:

- `STRIPE_SECRET_KEY`
- `STRIPE_WEBHOOK_SECRET`
- `BASE_URL`
- `SESSION_SECRET`
- `DOWNLOAD_TOKEN_SECRET`

Local webhook forwarding example:

```bash
stripe listen --forward-to localhost:3000/stripe/webhook
```

Use the printed webhook signing secret as `STRIPE_WEBHOOK_SECRET`.

## Features

### Storefront

- Lists active products
- Starts a Stripe Checkout session for logged-in users
- Disables checkout gracefully when Stripe is not configured

### Customer Dashboard

- Displays all orders
- Shows download links for paid purchases
- Keeps access to downloads after the payment flow finishes

### Admin Panel

- Manage products and download URLs
- Archive products without breaking old orders
- Promote or demote admins
- Activate or deactivate users
- Review orders and adjust their status

## Notes

- Currency is currently configured as USD.
- Download links redirect to the product's configured download URL.
- Session storage and main app data are both kept under `data/`.