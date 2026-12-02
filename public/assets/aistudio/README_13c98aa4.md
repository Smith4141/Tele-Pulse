# Telegram Opt-In Broadcast System — সেটআপ নির্দেশনা

এই সিস্টেমটা সম্পূর্ণ আলাদা, পরিষ্কার একটা প্রজেক্ট হিসেবে বানানো —
শুধুমাত্র তাদের মেসেজ পাঠায় যারা সত্যিকারভাবে আপনার Telegram বট-এ
`/start` চেপে সম্মতি দিয়েছে।

## ফাইলগুলো

| ফাইল | কাজ |
|---|---|
| `optin-form.html` | ওয়েবসাইট ফর্ম — নাম, ফোন, consent checkbox |
| `telegram-webhook.ts` | সার্ভার: ফর্ম সাবমিশন গ্রহণ + Telegram `/start` `/stop` হ্যান্ডলিং |
| `broadcast.ts` | শুধু verified সাবস্ক্রাইবারদের ক্যাম্পেইন মেসেজ পাঠানোর স্ক্রিপ্ট |

## ধাপে ধাপে সেটআপ

1. **বট বানান**: Telegram-এ `@BotFather`-কে মেসেজ দিন, `/newbot` দিয়ে একটা বট বানান, টোকেন সেভ করুন।
2. **Firebase প্রজেক্ট**: একটা নতুন (অথবা বিদ্যমান, কিন্তু আলাদা) Firebase প্রজেক্টে Firestore চালু করুন।
3. **এনভায়রনমেন্ট ভ্যারিয়েবল সেট করুন**:
   ```
   BOT_TOKEN=আপনার_বট_টোকেন
   PORT=3000
   GOOGLE_APPLICATION_CREDENTIALS=path/to/service-account.json
   ```
4. **ইনস্টল ও রান**:
   ```bash
   npm install express firebase-admin node-fetch
   npx ts-node telegram-webhook.ts
   ```
5. **Webhook রেজিস্টার করুন** (আপনার সার্ভার পাবলিকলি অ্যাক্সেসযোগ্য হওয়ার পর):
   ```bash
   curl "https://api.telegram.org/bot<BOT_TOKEN>/setWebhook?url=https://yourdomain.com/telegram-webhook"
   ```
6. **`optin-form.html`-এ** `BACKEND_URL` আর `BOT_USERNAME` বসিয়ে ওয়েবসাইটে বসান।
7. **ক্যাম্পেইন পাঠাতে**:
   ```bash
   npx ts-node broadcast.ts "আপনার অফারের টেক্সট এখানে"
   ```

## Firestore স্কিমা

**`subscribers` কালেকশন:**
```
{
  name: string,
  phone: string,
  chatId: number | null,
  status: "pending" | "verified",
  unsubscribed: boolean,
  consentGiven: boolean,
  consentDate: timestamp,
  source: string
}
```

**`campaign_logs` কালেকশন:** প্রতিটা broadcast রানের সারসংক্ষেপ (কতজন পেয়েছে, কতজন ব্যর্থ)।

## মনে রাখবেন

- যারা `pending` অবস্থায় আছে (বট-এ কখনো `/start` করেনি), তাদের কখনো মেসেজ পাঠানো হবে না — এটাই এই সিস্টেমের মূল সুরক্ষা।
- `/stop` লেখা বা বট ব্লক করা সাবস্ক্রাইবারদের স্বয়ংক্রিয়ভাবে বাদ দেওয়া হয়।
- Telegram-এর rate limit মেনে চলতে `broadcast.ts`-এ প্রতি মেসেজের মাঝে ১.২ সেকেন্ড বিরতি রাখা আছে — বড় লিস্টে এটা কমাবেন না, নাহলে বট সাময়িকভাবে ব্লক হতে পারে।
