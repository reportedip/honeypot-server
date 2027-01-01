<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Content;

/**
 * Pages and news of a small company, so a fresh installation looks lived in.
 *
 * Without them the WordPress site shows only "Hello world!", and the Drupal and
 * Joomla sites have no content at all. Only seeded once, and only when the
 * operator has not created anything yet.
 */
final class StarterContent
{
    private const MARKER_PREFIX = '.starter_content_';

    /**
     * Seed the starter content if this site has none of its own.
     */
    public static function seedIfNeeded(
        ContentRepository $repo,
        string $dataDir,
        string $profile,
        string $language = 'en'
    ): void {
        $marker = $dataDir . '/' . self::MARKER_PREFIX . $profile;
        if (!is_dir($dataDir) || file_exists($marker)) {
            return;
        }

        // Mode "x" lets exactly one of several parallel PHP processes through.
        $handle = @fopen($marker, 'x');
        if ($handle === false) {
            return;
        }
        fclose($handle);

        $slugs = array_column($repo->getPaginated($profile, 1, 10)['entries'], 'slug');
        if (array_diff($slugs, WordPressDefaults::SLUGS) === []) {
            self::seed($repo, $profile, $language);
        }
    }

    /**
     * Insert the pages and a random selection of the news with random dates, so
     * that no two installations look the same.
     */
    public static function seed(ContentRepository $repo, string $profile, string $language = 'en'): void
    {
        $isGerman = $language === 'de';
        $news = $isGerman ? self::newsDe() : self::newsEn();
        unset($news[array_rand($news)]);

        $time = time();
        foreach ($isGerman ? self::pagesDe() : self::pagesEn() as $entry) {
            self::insert($repo, $profile, 'page', $entry, $time - random_int(300, 500) * 86400);
        }
        foreach ($news as $entry) {
            $time -= random_int(9 * 86400, 45 * 86400);
            $entry['category'] = $isGerman ? 'Aktuelles' : 'News';
            self::insert($repo, $profile, 'post', $entry, $time);
        }
    }

    /**
     * @param array<string, string> $entry
     */
    private static function insert(ContentRepository $repo, string $profile, string $type, array $entry, int $time): void
    {
        if ($repo->getBySlug($profile, $entry['slug']) !== null) {
            return;
        }

        $repo->insert($entry + [
            'cms_profile'      => $profile,
            'author'           => 'admin',
            'category'         => '',
            'status'           => 'published',
            'content_type'     => $type,
            // Office hours, to the minute.
            'published_date'   => date('Y-m-d ', $time) . sprintf('%02d:%02d:00', random_int(8, 16), random_int(0, 59)),
            'meta_description' => $entry['excerpt'],
        ]);
    }

    /**
     * @return array<int, array<string, string>>
     */
    private static function pagesEn(): array
    {
        return [
            [
                'title'   => 'About us',
                'slug'    => 'about',
                'excerpt' => 'Who we are and how we work.',
                'content' => '<p>We are a small team with short distances between desks. Most of our customers come from the region, and many have been with us for years.</p>'
                    . '<h2>How we work</h2><p>You talk to the person who does the job. We agree on the scope and the price before we start, and we call you when something changes along the way.</p>'
                    . '<h2>Where to find us</h2><p>Our office is open from Monday to Friday. Please arrange an appointment before you come by, so that the right person has time for you.</p>',
            ],
            [
                'title'   => 'Services',
                'slug'    => 'services',
                'excerpt' => 'What we can do for you.',
                'content' => '<p>Every project starts with a conversation. Tell us what you need and we will tell you honestly whether we are the right people for it.</p>'
                    . '<ul><li>Advice and planning</li><li>Implementation with a fixed contact person</li><li>Maintenance and support after handover</li></ul>'
                    . '<h2>What it costs</h2><p>You receive a written quote with all items listed. It is free of charge and valid for 30 days.</p>',
            ],
        ];
    }

    /**
     * @return array<int, array<string, string>>
     */
    private static function newsEn(): array
    {
        return [
            [
                'title'   => 'We are looking for support in the office',
                'slug'    => 'support-in-the-office',
                'excerpt' => 'Part time, 20 hours a week, flexible mornings. We are looking forward to hearing from you.',
                'content' => '<p>Our inbox keeps growing, so we would like to add one more person to the team. The job is part time, 20 hours a week, mainly in the mornings.</p>'
                    . '<h2>What you will do</h2><ul><li>Answer calls and emails</li><li>Plan appointments</li><li>Prepare quotes and invoices</li></ul>'
                    . '<p>You do not need to know our trade yet, we will show you everything. A short email with your CV is enough.</p>',
            ],
            [
                'title'   => 'New phone hours',
                'slug'    => 'new-phone-hours',
                'excerpt' => 'From now on you can reach us on Thursdays until 6 pm.',
                'content' => '<p>Several customers told us that they can only call after work. From now on our phone is staffed until 6 pm on Thursdays.</p>'
                    . '<p>On all other working days you can reach us from 9 am to 4 pm as before. Outside these hours please use the contact form, we usually answer on the next working day.</p>',
            ],
            [
                'title'   => 'A look back at our open day',
                'slug'    => 'open-day',
                'excerpt' => 'More visitors than chairs, and the cake was gone by three.',
                'content' => '<p>We had expected thirty guests and had to borrow chairs from next door. Thank you to everyone who came by, asked questions and stayed for a coffee.</p>'
                    . '<p>Many of you wanted to know how a project runs from the first call to the handover. We will write that down and publish it here.</p>'
                    . '<p>The next open day is planned for next year. We will announce the date in good time.</p>',
            ],
            [
                'title'   => 'How a project with us runs',
                'slug'    => 'how-a-project-runs',
                'excerpt' => 'From the first call to the handover in four steps.',
                'content' => '<p>We hear this question in almost every first call, so here is the short answer.</p>'
                    . '<ol><li>We talk about your goal, by phone or in person.</li><li>You receive a written quote with a schedule.</li><li>We do the work and show you the state once a week.</li><li>We hand over together and stay reachable afterwards.</li></ol>'
                    . '<p>Small jobs take a few days, larger ones several weeks. You will know the date before you decide.</p>',
            ],
            [
                'title'   => 'Our website has a new look',
                'slug'    => 'new-website',
                'excerpt' => 'Less text, larger type and everything readable on the phone.',
                'content' => '<p>The old site was getting on in years. We removed what nobody read, made the type larger and sorted the rest.</p>'
                    . '<p>If you find a link that leads nowhere or miss something you used to find here, please send us a message.</p>',
            ],
            [
                'title'   => 'Why we ask so many questions first',
                'slug'    => 'questions-first',
                'excerpt' => 'Ten minutes at the start save days at the end.',
                'content' => '<p>"Can you just give me a price?" We would love to. But a number without knowing the job helps nobody, because it is either too high or it does not hold.</p>'
                    . '<p>So we ask first: what is it for, who will use it, and what has to be finished by when? That takes ten minutes on the phone and usually saves several days later.</p>'
                    . '<p>If you already have notes or a sketch, send them along with your message. Handwritten is fine.</p>',
            ],
        ];
    }

    /**
     * @return array<int, array<string, string>>
     */
    private static function pagesDe(): array
    {
        return [
            [
                'title'   => 'Über uns',
                'slug'    => 'ueber-uns',
                'excerpt' => 'Wer wir sind und wie wir arbeiten.',
                'content' => '<p>Wir sind ein kleines Team mit kurzen Wegen. Die meisten Kunden kommen aus der Region, viele begleiten wir seit Jahren.</p>'
                    . '<h2>So arbeiten wir</h2><p>Sie sprechen mit der Person, die Ihren Auftrag erledigt. Umfang und Preis stehen fest, bevor wir anfangen. Ändert sich unterwegs etwas, rufen wir Sie an.</p>'
                    . '<h2>So finden Sie uns</h2><p>Unser Büro ist von Montag bis Freitag besetzt. Bitte vereinbaren Sie vorher einen Termin, damit die richtige Person Zeit für Sie hat.</p>',
            ],
            [
                'title'   => 'Leistungen',
                'slug'    => 'leistungen',
                'excerpt' => 'Was wir für Sie tun können.',
                'content' => '<p>Jeder Auftrag beginnt mit einem Gespräch. Sagen Sie uns, was Sie brauchen, und wir sagen Ihnen ehrlich, ob wir die Richtigen dafür sind.</p>'
                    . '<ul><li>Beratung und Planung</li><li>Umsetzung mit festem Ansprechpartner</li><li>Wartung und Betreuung nach der Übergabe</li></ul>'
                    . '<h2>Was es kostet</h2><p>Sie erhalten ein schriftliches Angebot mit allen Positionen. Es ist kostenlos und 30 Tage gültig.</p>',
            ],
        ];
    }

    /**
     * @return array<int, array<string, string>>
     */
    private static function newsDe(): array
    {
        return [
            [
                'title'   => 'Wir suchen Verstärkung fürs Büro',
                'slug'    => 'verstaerkung-fuers-buero',
                'excerpt' => 'Teilzeit, 20 Stunden pro Woche, vormittags flexibel. Wir freuen uns auf Ihre Nachricht.',
                'content' => '<p>Unser Posteingang wächst, deshalb suchen wir eine weitere Person fürs Team. Die Stelle umfasst 20 Stunden pro Woche, überwiegend vormittags.</p>'
                    . '<h2>Ihre Aufgaben</h2><ul><li>Anrufe und E-Mails beantworten</li><li>Termine planen</li><li>Angebote und Rechnungen vorbereiten</li></ul>'
                    . '<p>Unser Fach müssen Sie noch nicht kennen, wir zeigen Ihnen alles. Eine kurze E-Mail mit Lebenslauf genügt.</p>',
            ],
            [
                'title'   => 'Neue Telefonzeiten',
                'slug'    => 'neue-telefonzeiten',
                'excerpt' => 'Donnerstags erreichen Sie uns jetzt bis 18 Uhr.',
                'content' => '<p>Mehrere Kunden haben uns gesagt, dass sie erst nach Feierabend anrufen können. Donnerstags ist unser Telefon deshalb ab sofort bis 18 Uhr besetzt.</p>'
                    . '<p>An allen anderen Werktagen erreichen Sie uns wie bisher von 9 bis 16 Uhr. Außerhalb dieser Zeiten nutzen Sie bitte das Kontaktformular, wir antworten in der Regel am nächsten Werktag.</p>',
            ],
            [
                'title'   => 'Rückblick auf den Tag der offenen Tür',
                'slug'    => 'tag-der-offenen-tuer',
                'excerpt' => 'Mehr Besucher als Stühle, und der Kuchen war um drei Uhr weg.',
                'content' => '<p>Mit dreißig Gästen hatten wir gerechnet, am Ende mussten wir uns Stühle von nebenan leihen. Danke an alle, die vorbeigekommen sind, Fragen gestellt haben und auf einen Kaffee geblieben sind.</p>'
                    . '<p>Viele wollten wissen, wie ein Auftrag vom ersten Anruf bis zur Übergabe abläuft. Das schreiben wir auf und veröffentlichen es hier.</p>'
                    . '<p>Der nächste Tag der offenen Tür ist für das kommende Jahr geplant. Den Termin geben wir rechtzeitig bekannt.</p>',
            ],
            [
                'title'   => 'So läuft ein Auftrag bei uns ab',
                'slug'    => 'so-laeuft-ein-auftrag-ab',
                'excerpt' => 'Vom ersten Anruf bis zur Übergabe in vier Schritten.',
                'content' => '<p>Diese Frage hören wir in fast jedem Erstgespräch. Hier ist die kurze Antwort.</p>'
                    . '<ol><li>Wir sprechen über Ihr Ziel, am Telefon oder vor Ort.</li><li>Sie erhalten ein schriftliches Angebot mit Zeitplan.</li><li>Wir setzen um und zeigen Ihnen einmal pro Woche den Stand.</li><li>Wir übergeben gemeinsam und bleiben danach erreichbar.</li></ol>'
                    . '<p>Kleine Aufträge dauern wenige Tage, größere mehrere Wochen. Den Termin kennen Sie, bevor Sie sich entscheiden.</p>',
            ],
            [
                'title'   => 'Unsere Website sieht jetzt anders aus',
                'slug'    => 'neue-website',
                'excerpt' => 'Weniger Text, größere Schrift und alles auch am Handy lesbar.',
                'content' => '<p>Die alte Seite war in die Jahre gekommen. Wir haben entfernt, was niemand gelesen hat, die Schrift vergrößert und den Rest sortiert.</p>'
                    . '<p>Führt ein Link ins Leere oder fehlt Ihnen etwas, das Sie hier früher gefunden haben? Dann schreiben Sie uns bitte.</p>',
            ],
            [
                'title'   => 'Warum wir erst einmal viele Fragen stellen',
                'slug'    => 'erst-fragen',
                'excerpt' => 'Zehn Minuten am Anfang sparen Tage am Ende.',
                'content' => '<p>„Können Sie mir kurz einen Preis nennen?“ Das würden wir gern. Eine Zahl ohne Kenntnis der Aufgabe hilft aber niemandem, denn sie ist entweder zu hoch oder sie hält nicht.</p>'
                    . '<p>Deshalb fragen wir zuerst: Wofür ist es, wer nutzt es, und was muss bis wann fertig sein? Das dauert am Telefon zehn Minuten und spart später meist mehrere Tage.</p>'
                    . '<p>Haben Sie schon Notizen oder eine Skizze? Schicken Sie sie mit Ihrer Nachricht mit. Handschriftlich reicht.</p>',
            ],
        ];
    }
}
