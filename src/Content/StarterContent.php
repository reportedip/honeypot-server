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
     * Insert the pages and a random selection of the news in random order, with
     * random dates and wording. The texts are public: the same titles on every
     * installation would be found with one search.
     */
    public static function seed(ContentRepository $repo, string $profile, string $language = 'en'): void
    {
        $isGerman = $language === 'de';
        $news = $isGerman ? self::newsDe() : self::newsEn();
        shuffle($news);
        $news = array_slice($news, 0, random_int(5, 7));

        $categories = $isGerman ? ['Aktuelles', 'Neuigkeiten', 'Aus dem Betrieb', 'Blog'] : ['News', 'Updates', 'From the office', 'Blog'];
        $category = $categories[array_rand($categories)];
        $time = time();
        foreach ($isGerman ? self::pagesDe() : self::pagesEn() as $entry) {
            self::insert($repo, $profile, 'page', $entry, $time - random_int(300, 500) * 86400);
        }
        foreach ($news as $entry) {
            $time -= random_int(9 * 86400, 45 * 86400);
            $entry['category'] = $category;
            self::insert($repo, $profile, 'post', $entry, $time);
        }
    }

    /**
     * Choose one of the alternatives in every {a|b|c}. The same group gets the
     * same choice within an entry, so that summary and text agree.
     *
     * @param array<string, string> $entry
     * @return array<string, string>
     */
    private static function chooseWording(array $entry): array
    {
        $chosen = [];
        foreach ($entry as &$text) {
            // From the inside out, a group may contain another one
            do {
                $text = preg_replace_callback('/\{([^{}]+)\}/', static function (array $match) use (&$chosen): string {
                    $options = explode('|', $match[1]);

                    return $chosen[$match[1]] ??= $options[array_rand($options)];
                }, $text, -1, $count) ?? $text;
            } while ($count > 0);
        }
        unset($text);

        $ascii = strtr(mb_strtolower($entry['title']), ['ä' => 'ae', 'ö' => 'oe', 'ü' => 'ue', 'ß' => 'ss']);

        return $entry + ['slug' => trim(preg_replace('/[^a-z0-9]+/', '-', $ascii) ?? '', '-')];
    }

    /**
     * @param array<string, string> $entry
     */
    private static function insert(ContentRepository $repo, string $profile, string $type, array $entry, int $time): void
    {
        $entry = self::chooseWording($entry);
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
     * @return list<array<string, string>>
     */
    private static function pagesEn(): array
    {
        return [
            [
                'title'   => 'About us',
                'slug'    => 'about',
                'excerpt' => '{Who we are and how we work.|The people behind the name.|A few words about our team.}',
                'content' => '<p>We are a {small team with short distances between desks|team of seven|small office with people who have worked together for a long time}. Most of our customers come from the region, and {many have been with us for years|many of them came because a neighbour told them about us}.</p>'
                    . '<h2>How we work</h2><p>{You talk to the person who does the job.|The person you call is the person who does the work.} {We agree on the scope and the price before we start.|Scope and price are settled before anything begins.|You know the price before the work starts.} {If something changes along the way, we call you.|Should plans change, you hear from us first.|We get in touch as soon as something changes.}</p>'
                    . '<h2>Where to find us</h2><p>{Our office is open|We are in the office|You can reach us} from Monday to {Friday|Thursday, and on Friday until noon}. {Please arrange an appointment before you come by.|A short call before your visit helps us to make time for you.|It is best to book a time in advance.}</p>',
            ],
            [
                'title'   => 'Services',
                'slug'    => 'services',
                'excerpt' => '{What we can do for you.|An overview of our work.|How we can help.}',
                'content' => '<p>{Every project starts with a conversation.|It all starts with a talk.} {Tell us what you need, and you get an honest answer.|Describe your plans, and we say openly whether we can help.|We listen first and then make a suggestion.}</p>'
                    . '<ul><li>{Advice and planning|Consultation and planning}</li><li>{Implementation with a fixed contact person|Implementation from one source}</li><li>{Maintenance and support after handover|Support after the handover}</li></ul>'
                    . '<h2>What it costs</h2><p>{You receive a written quote with all items listed.|Every quote lists the single items.|We send you a detailed quote in writing.} {It is free of charge and valid for|It costs nothing and stays valid for} {30 days|four weeks|six weeks}.</p>',
            ],
        ];
    }

    /**
     * @return list<array<string, string>>
     */
    private static function newsEn(): array
    {
        return [
            [
                'title'   => '{We are looking for support in the office|Join our office team|Part-time position in our office}',
                'excerpt' => 'Part time, {15|20|25} hours a week, {flexible mornings|mainly in the mornings}. We are looking forward to hearing from you.',
                'content' => '<p>{Our inbox keeps growing, so we would like to add one more person to the team.|There is more to do than we can manage, so we are looking for one more person.} The job is part time, {15|20|25} hours a week.</p>'
                    . '<h2>What you will do</h2><ul><li>Answer calls and emails</li><li>Plan appointments</li><li>Prepare quotes and invoices</li></ul>'
                    . '<p>You do not need to know our trade yet, we will show you everything. {A short email with your CV is enough.|Just send us a few lines and your CV.}</p>',
            ],
            [
                'title'   => '{New phone hours|Call us after work|Longer phone hours}',
                'excerpt' => 'From now on you can reach us on {Tuesdays|Wednesdays|Thursdays} until {6 pm|6.30 pm|7 pm}.',
                'content' => '<p>{Several customers told us that they can only call after work.|Not everyone can call us during the day.} From now on our phone is staffed until {6 pm|6.30 pm|7 pm} on {Tuesdays|Wednesdays|Thursdays}.</p>'
                    . '<p>On all other working days you can reach us from {8 am|9 am} to {4 pm|5 pm} as before. Outside these hours please use the contact form, we usually answer on the next working day.</p>',
            ],
            [
                'title'   => '{A look back at our open day|Thank you for visiting our open day|Our open day in retrospect}',
                'excerpt' => '{More visitors than chairs, and the cake was gone by three.|Many good conversations and an empty coffee machine.}',
                'content' => '<p>We had expected {twenty|thirty|forty} guests and had to borrow chairs from next door. Thank you to everyone who came by, asked questions and stayed for a coffee.</p>'
                    . '<p>Many of you wanted to know how a project runs from the first call to the handover. {We will write that down and publish it here.|We will explain it here soon.}</p>'
                    . '<p>The next open day is planned for next year. We will announce the date in good time.</p>',
            ],
            [
                'title'   => '{How a project with us runs|From the first call to the handover|Four steps to your project}',
                'excerpt' => '{What happens after you call us.|The way from your idea to the result.|A question we hear in almost every first call.}',
                'content' => '<p>{We hear this question in almost every first call, so here is the short answer.|Many people ask what happens after they get in touch. Here is the plan.}</p>'
                    . '<ol><li>We talk about your goal, by phone or in person.</li><li>You receive a written quote with a schedule.</li><li>We do the work and show you the state {once a week|every Friday}.</li><li>We hand over together and stay reachable afterwards.</li></ol>'
                    . '<p>Small jobs take a few days, larger ones several weeks. You will know the date before you decide.</p>',
            ],
            [
                'title'   => '{Our website has a new look|The new website is online|We have tidied up our website}',
                'excerpt' => '{Less text, larger type and everything readable on the phone.|Shorter, clearer and made for the phone.}',
                'content' => '<p>{The old site was getting on in years.|Our old website came from another time.} We removed what nobody read, made the type larger and sorted the rest.</p>'
                    . '<p>If you find a link that leads nowhere or miss something you used to find here, please send us a message.</p>',
            ],
            [
                'title'   => '{Why we ask so many questions first|Questions first, price second|Why there is no price without a conversation}',
                'excerpt' => 'A few minutes at the start save days at the end.',
                'content' => '<p>{"Can you just give me a price?" We would love to.|Many people ask for a price in the first sentence. We understand that.} But a number without knowing the job helps nobody, because it is either too high or it does not hold.</p>'
                    . '<p>So we ask first: what is it for, who will use it, and what has to be finished by when? That takes {ten|fifteen} minutes on the phone and usually saves several days later.</p>'
                    . '<p>If you already have notes or a sketch, send them along with your message. {Handwritten is fine.|A photo of a piece of paper will do.}</p>',
            ],
            [
                'title'   => '{Our office is closed for a few days|Closed for a short break|We are taking a short break}',
                'excerpt' => 'We are back on {Monday|Tuesday|Wednesday}. Running projects are looked after.',
                'content' => '<p>{Everyone needs a few days off, and we are taking them together.|Our office stays closed for a few days.} We are back on {Monday|Tuesday|Wednesday} and answer all messages in the order in which they arrive.</p>'
                    . '<p>If you have a running project with us, you have the mobile number of your contact person. Please use it only if it cannot wait.</p>',
            ],
            [
                'title'   => '{New in the team: welcome, {Laura|Daniel|Emma|Oliver|Hannah|James|Sophie|Mark}|Welcome to the team, {Laura|Daniel|Emma|Oliver|Hannah|James|Sophie|Mark}|{Laura|Daniel|Emma|Oliver|Hannah|James|Sophie|Mark} joins our team}',
                'excerpt' => '{Laura|Daniel|Emma|Oliver|Hannah|James|Sophie|Mark} has been working with us since the beginning of the month.',
                'content' => '<p>{Laura|Daniel|Emma|Oliver|Hannah|James|Sophie|Mark} has been part of our team since the beginning of the month and {looks after quotes and schedules|takes care of planning|is the new contact person for existing customers}.</p>'
                    . '<p>{In the first weeks there is a lot to learn, so please be patient if a call takes a little longer.|You may already have spoken on the phone.} We are glad to have found someone who fits in so well.</p>',
            ],
            [
                'title'   => '{Ten years in the same place|We are celebrating a birthday|A small anniversary}',
                'excerpt' => '{Time flies: a few numbers and a big thank you.|A short look back, and thank you for your trust.}',
                'content' => '<p>When we started, we had two desks, one telephone and {a borrowed printer|a coffee machine that leaked}. The telephone number is still the same.</p>'
                    . '<p>{We would not be here without customers who recommend us to others.|Most new customers come to us because someone recommended us.} Thank you for that.</p>',
            ],
            [
                'title'   => '{We have moved one floor up|New rooms, same address|More space for meetings}',
                'excerpt' => '{Same address, same phone number, more room.|The address stays the same, only the stairs got longer.}',
                'content' => '<p>{Our old rooms had become too small.|For a long time we held meetings in the kitchen.} Now there is a proper meeting room with space for {six|eight|ten} people.</p>'
                    . '<p>The address and the phone number stay the same. {There is a lift.|Please ring the bell at the front door, we will come down.}</p>',
            ],
        ];
    }

    /**
     * @return list<array<string, string>>
     */
    private static function pagesDe(): array
    {
        return [
            [
                'title'   => 'Über uns',
                'slug'    => 'ueber-uns',
                'excerpt' => '{Wer wir sind und wie wir arbeiten.|Die Menschen hinter dem Namen.|Ein paar Worte über unser Team.}',
                'content' => '<p>Wir sind {ein kleines Team mit kurzen Wegen|ein Team von sieben Leuten|ein kleines Büro, in dem sich alle seit Langem kennen}. Die meisten Kunden kommen aus der Region, {viele begleiten wir seit Jahren|viele kamen auf Empfehlung}.</p>'
                    . '<h2>So arbeiten wir</h2><p>{Sie sprechen mit der Person, die Ihren Auftrag erledigt.|Wer bei Ihnen ans Telefon geht, kennt auch Ihren Auftrag.} {Umfang und Preis stehen fest, bevor wir anfangen.|Den Preis kennen Sie, bevor die Arbeit beginnt.|Vor dem Start klären wir Umfang und Kosten.} {Ändert sich unterwegs etwas, rufen wir Sie an.|Wenn sich etwas ändert, erfahren Sie es sofort.|Bei Änderungen melden wir uns gleich bei Ihnen.}</p>'
                    . '<h2>So finden Sie uns</h2><p>{Unser Büro ist|Das Telefon ist|Unser Empfang ist} von Montag bis {Freitag|Donnerstag und am Freitag bis mittags} besetzt. {Bitte vereinbaren Sie vor einem Besuch einen Termin.|Rufen Sie vor Ihrem Besuch kurz an, dann nehmen wir uns Zeit.|Am besten sprechen Sie Ihren Besuch vorher mit uns ab.}</p>',
            ],
            [
                'title'   => 'Leistungen',
                'slug'    => 'leistungen',
                'excerpt' => '{Was wir für Sie tun können.|Unsere Arbeit im Überblick.|So helfen wir Ihnen weiter.}',
                'content' => '<p>{Jeder Auftrag beginnt mit einem Gespräch.|Am Anfang steht immer ein Gespräch.} {Sagen Sie uns, was Sie brauchen, und Sie bekommen eine ehrliche Antwort.|Schildern Sie uns Ihr Vorhaben, wir sagen offen, ob wir helfen können.|Wir hören erst zu und machen dann einen Vorschlag.}</p>'
                    . '<ul><li>{Beratung und Planung|Beratung, Planung und Angebot}</li><li>{Umsetzung mit festem Ansprechpartner|Umsetzung aus einer Hand}</li><li>{Wartung und Betreuung nach der Übergabe|Betreuung nach der Übergabe}</li></ul>'
                    . '<h2>Was es kostet</h2><p>{Sie erhalten ein schriftliches Angebot mit allen Positionen.|Im Angebot steht jede Position einzeln.|Wir schicken Ihnen ein ausführliches Angebot.} {Es ist kostenlos und|Es kostet nichts und ist} {30 Tage|vier Wochen|sechs Wochen} gültig.</p>',
            ],
        ];
    }

    /**
     * @return list<array<string, string>>
     */
    private static function newsDe(): array
    {
        return [
            [
                'title'   => '{Wir suchen Verstärkung fürs Büro|Teilzeitstelle im Büro zu besetzen|Kommen Sie in unser Büroteam}',
                'excerpt' => 'Teilzeit, {15|20|25} Stunden pro Woche, {vormittags flexibel|überwiegend vormittags}. Wir freuen uns auf Ihre Nachricht.',
                'content' => '<p>{Unser Posteingang wächst, deshalb suchen wir eine weitere Person fürs Team.|Es gibt mehr zu tun, als wir schaffen. Deshalb suchen wir eine weitere Person.} Die Stelle umfasst {15|20|25} Stunden pro Woche.</p>'
                    . '<h2>Ihre Aufgaben</h2><ul><li>Anrufe und E-Mails beantworten</li><li>Termine planen</li><li>Angebote und Rechnungen vorbereiten</li></ul>'
                    . '<p>Unser Fach müssen Sie noch nicht kennen, wir zeigen Ihnen alles. {Eine kurze E-Mail mit Lebenslauf genügt.|Ein paar Zeilen und Ihr Lebenslauf reichen uns.}</p>',
            ],
            [
                'title'   => '{Neue Telefonzeiten|Länger erreichbar|Jetzt auch nach Feierabend erreichbar}',
                'excerpt' => '{Dienstags|Mittwochs|Donnerstags} erreichen Sie uns jetzt bis {18 Uhr|18.30 Uhr|19 Uhr}.',
                'content' => '<p>{Mehrere Kunden haben uns gesagt, dass sie erst nach Feierabend anrufen können.|Nicht jeder kann tagsüber telefonieren.} {Dienstags|Mittwochs|Donnerstags} ist unser Telefon deshalb ab sofort bis {18 Uhr|18.30 Uhr|19 Uhr} besetzt.</p>'
                    . '<p>An allen anderen Werktagen erreichen Sie uns wie bisher von {8|9} bis {16|17} Uhr. Außerhalb dieser Zeiten nutzen Sie bitte das Kontaktformular, wir antworten in der Regel am nächsten Werktag.</p>',
            ],
            [
                'title'   => '{Rückblick auf den Tag der offenen Tür|Danke für Ihren Besuch|So war unser Tag der offenen Tür}',
                'excerpt' => '{Mehr Besucher als Stühle, und der Kuchen war um drei Uhr weg.|Viele gute Gespräche und eine leere Kaffeemaschine.}',
                'content' => '<p>Mit {zwanzig|dreißig|vierzig} Gästen hatten wir gerechnet, am Ende mussten wir uns Stühle von nebenan leihen. Danke an alle, die vorbeigekommen sind, Fragen gestellt haben und auf einen Kaffee geblieben sind.</p>'
                    . '<p>Viele wollten wissen, wie ein Auftrag vom ersten Anruf bis zur Übergabe abläuft. {Das schreiben wir auf und veröffentlichen es hier.|Das erklären wir demnächst an dieser Stelle.}</p>'
                    . '<p>Der nächste Tag der offenen Tür ist für das kommende Jahr geplant. Den Termin geben wir rechtzeitig bekannt.</p>',
            ],
            [
                'title'   => '{So läuft ein Auftrag bei uns ab|Vom ersten Anruf bis zur Übergabe|In vier Schritten zum Ergebnis}',
                'excerpt' => '{Was nach Ihrem Anruf passiert.|Der Weg von der Idee zum Ergebnis.|Eine Frage aus fast jedem Erstgespräch.}',
                'content' => '<p>{Diese Frage hören wir in fast jedem Erstgespräch. Hier ist die kurze Antwort.|Viele möchten wissen, wie es nach der ersten Nachricht weitergeht. So sieht der Plan aus.}</p>'
                    . '<ol><li>Wir sprechen über Ihr Ziel, am Telefon oder vor Ort.</li><li>Sie erhalten ein schriftliches Angebot mit Zeitplan.</li><li>Wir setzen um und zeigen Ihnen {einmal pro Woche|jeden Freitag} den Stand.</li><li>Wir übergeben gemeinsam und bleiben danach erreichbar.</li></ol>'
                    . '<p>Kleine Aufträge dauern wenige Tage, größere mehrere Wochen. Den Termin kennen Sie, bevor Sie sich entscheiden.</p>',
            ],
            [
                'title'   => '{Unsere Website sieht jetzt anders aus|Die neue Website ist online|Wir haben unsere Website aufgeräumt}',
                'excerpt' => '{Weniger Text, größere Schrift und alles auch am Handy lesbar.|Kürzer, klarer und fürs Handy gemacht.}',
                'content' => '<p>{Die alte Seite war in die Jahre gekommen.|Unsere alte Website stammte aus einer anderen Zeit.} Wir haben entfernt, was niemand gelesen hat, die Schrift vergrößert und den Rest sortiert.</p>'
                    . '<p>Führt ein Link ins Leere oder fehlt Ihnen etwas, das Sie hier früher gefunden haben? Dann schreiben Sie uns bitte.</p>',
            ],
            [
                'title'   => '{Warum wir erst einmal viele Fragen stellen|Erst die Fragen, dann der Preis|Warum es ohne Gespräch keinen Preis gibt}',
                'excerpt' => 'Ein paar Minuten am Anfang sparen Tage am Ende.',
                'content' => '<p>{„Können Sie mir kurz einen Preis nennen?“ Das würden wir gern.|Viele fragen im ersten Satz nach dem Preis. Das verstehen wir.} Eine Zahl ohne Kenntnis der Aufgabe hilft aber niemandem, denn sie ist entweder zu hoch oder sie hält nicht.</p>'
                    . '<p>Deshalb fragen wir zuerst: Wofür ist es, wer nutzt es, und was muss bis wann fertig sein? Das dauert am Telefon {zehn|fünfzehn} Minuten und spart später meist mehrere Tage.</p>'
                    . '<p>Haben Sie schon Notizen oder eine Skizze? Schicken Sie sie mit Ihrer Nachricht mit. {Handschriftlich reicht.|Ein Foto vom Zettel reicht.}</p>',
            ],
            [
                'title'   => '{Unser Büro macht ein paar Tage Pause|Kurze Betriebspause|Wir sind ein paar Tage im Urlaub}',
                'excerpt' => 'Ab {Montag|Dienstag|Mittwoch} sind wir wieder da. Laufende Aufträge sind betreut.',
                'content' => '<p>{Ein paar freie Tage braucht jeder, und wir nehmen sie gemeinsam.|Unser Büro bleibt ein paar Tage geschlossen.} Ab {Montag|Dienstag|Mittwoch} sind wir wieder da und beantworten alle Nachrichten der Reihe nach.</p>'
                    . '<p>Wenn gerade ein Auftrag bei uns läuft, haben Sie die Mobilnummer Ihres Ansprechpartners. Bitte nutzen Sie sie nur, wenn es nicht warten kann.</p>',
            ],
            [
                'title'   => '{Neu im Team: {Laura|Daniel|Katrin|Oliver|Hannah|Jonas|Sophie|Markus}|Willkommen im Team, {Laura|Daniel|Katrin|Oliver|Hannah|Jonas|Sophie|Markus}|{Laura|Daniel|Katrin|Oliver|Hannah|Jonas|Sophie|Markus} verstärkt unser Team}',
                'excerpt' => '{Laura|Daniel|Katrin|Oliver|Hannah|Jonas|Sophie|Markus} arbeitet seit Anfang des Monats bei uns.',
                'content' => '<p>{Laura|Daniel|Katrin|Oliver|Hannah|Jonas|Sophie|Markus} gehört seit Anfang des Monats zum Team und {kümmert sich um Angebote und Termine|übernimmt die Planung|ist für unsere Bestandskunden da}.</p>'
                    . '<p>{In den ersten Wochen gibt es viel zu lernen. Haben Sie bitte etwas Geduld, wenn ein Anruf länger dauert.|Vielleicht haben Sie schon miteinander telefoniert.} Wir freuen uns, dass es so gut passt.</p>',
            ],
            [
                'title'   => '{Zehn Jahre am selben Ort|Wir feiern Geburtstag|Ein kleines Jubiläum}',
                'excerpt' => '{Die Zeit vergeht: ein paar Zahlen und ein großes Danke.|Ein kurzer Rückblick und danke für Ihr Vertrauen.}',
                'content' => '<p>Am Anfang hatten wir zwei Schreibtische, ein Telefon und {einen geliehenen Drucker|eine undichte Kaffeemaschine}. Die Telefonnummer ist bis heute dieselbe.</p>'
                    . '<p>{Ohne Kunden, die uns weiterempfehlen, gäbe es uns nicht mehr.|Die meisten neuen Kunden kommen, weil uns jemand empfohlen hat.} Danke dafür.</p>',
            ],
            [
                'title'   => '{Wir sind eine Etage höher gezogen|Neue Räume, gleiche Adresse|Mehr Platz für Besprechungen}',
                'excerpt' => '{Gleiche Adresse, gleiche Telefonnummer, mehr Platz.|Die Adresse bleibt, nur die Treppe ist länger geworden.}',
                'content' => '<p>{Unsere alten Räume waren zu klein geworden.|Lange Zeit haben wir uns in der Küche besprochen.} Jetzt gibt es einen richtigen Besprechungsraum für {sechs|acht|zehn} Personen.</p>'
                    . '<p>Adresse und Telefonnummer bleiben gleich. {Es gibt einen Aufzug.|Bitte klingeln Sie an der Haustür, wir kommen herunter.}</p>',
            ],
        ];
    }
}
