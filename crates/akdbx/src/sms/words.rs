//! The word lists of the SMS reader, case-folded.
//!
//! Every list is an allow-list. A wording that a list lacks costs one dropped text or one hidden word. It
//! cannot make the reader choose a number or show a word.

use std::collections::HashSet;
use std::sync::OnceLock;

/// A set of words: its own, and those of other lists.
pub struct Words {
    parts: &'static [&'static Words],
    own: &'static str,
    set: OnceLock<HashSet<&'static str>>,
}

impl Words {
    const fn new(parts: &'static [&'static Words], own: &'static str) -> Self {
        Words { parts, own, set: OnceLock::new() }
    }

    fn set(&self) -> &HashSet<&'static str> {
        self.set.get_or_init(|| {
            let parts = self.parts.iter().flat_map(|part| part.set().iter().copied());
            parts.chain(self.own.split_whitespace()).collect()
        })
    }

    pub fn has(&self, word: &str) -> bool {
        self.set().contains(word)
    }
}

/// Endings of compound nouns: Bestätigungscode, Einmalpasswort, smsTAN.
pub const COMPOUND: [&str; 6] = ["code", "kode", "kod", "passwort", "kennwort", "tan"];

/// Beginnings of words that make a noun a verification code: "verification", "one-time".
pub const STRONG: &[&str] = &[
    "verif",
    "vérif",
    "authenti",
    "autenti",
    "authori",
    "autori",
    "secur",
    "sécur",
    "segur",
    "sicher",
    "sicur",
    "säkerhet",
    "sikker",
    "beveilig",
    "login",
    "log-in",
    "logon",
    "signin",
    "sign-in",
    "anmeld",
    "inlog",
    "connexion",
    "one-time",
    "onetime",
    "single-use",
    "einmal",
    "engång",
    "engang",
    "two-factor",
    "two-step",
    "confirm",
    "bestätig",
    "bestaetig",
    "bevestig",
    "conferm",
    "bekræft",
    "bekreft",
    "access",
    "acces",
    "accès",
    "zugang",
    "activat",
    "activación",
    "aktivier",
    "freischalt",
    "validat",
    "approv",
    "identif",
    "registr",
    "reset",
    "recovery",
    "temporary",
    "unique",
    "único",
    "unico",
    "prüf",
    "sms",
    "otp",
    "passcode",
    "2fa",
    "2sv",
    "2-step",
    "2-factor",
    "3ds",
    "3d",
    "3-d",
];

/// Those of them that are not plain words. The reader still reads them.
pub const STRONG_MIXED: [&str; 7] = ["2fa", "2sv", "2-step", "2-factor", "3ds", "3d", "3-d"];

/// The same in two words.
pub const STRONG_PAIRS: [(&str, &str); 6] =
    [("one", "time"), ("single", "use"), ("two", "factor"), ("two", "step"), ("log", "in"), ("sign", "in")];

/// Nouns of a code, whatever stands before them. "TAN" in capitals counts too.
pub static SELF: Words = Words::new(&[], "otp passcode mtan pushtan chiptan phototan");

/// Nouns of a code unless an unknown word modifies them.
pub static CODE: Words = Words::new(&[], "code codes código codigo codice kod kode kód cod код");

/// Nouns of a secret that is not always a code.
pub static WEAK: Words =
    Words::new(&[], "password pin passwort kennwort contraseña senha clave token passphrase wachtwoord");

/// Words that leave the meaning of a label unchanged.
pub static FUNCTION: Words = Words::new(
    &[],
    "
    a an the this that these your my our its is are was be as at by for from in of on or and to via with
    use using enter type input please here new following below above current latest der die das den dem
    des ein eine einen ihr ihre ihren dein deine deinen mit und oder ist lautet bitte neuer neue hier
    für zum zur el la los las un una tu su este esta con y o es para de le les une votre ton ce cet
    cette avec et ou est pour du il lo tuo suo questo e è per di um uma seu sua com é do da het een uw
    je jouw met en voor
",
);

/// Forms of "is" between a label and its value.
pub static COPULA: Words = Words::new(&[], "is was are be ist war lautet es est è é er är jest");

/// Orders to use a code: "Use 482913 to sign in".
pub static IMPERATIVE: Words = Words::new(
    &[],
    "
    use enter type input submit insert provide verwenden verwende nutze nutzen benutze benutzen usa
    utiliza utilice ingresa ingrese introduce introduzca utilisez utilise saisissez saisis entrez tapez
    inserisci digita insira digite utilize gebruik
",
);

/// What a text asks to do with a code: "Verify with 482913".
pub static VERIFY: Words = Words::new(
    &[],
    "
    verify confirm authenticate approve authorize authorise continue proceed login bestätigen bestätige
    verifizieren verifica confirma vérifiez confirmez
",
);

/// "with", between such an order and the code.
pub static WITH: Words = Words::new(&[], "with using via mit con avec met");

/// What follows the code in an order.
pub static PARTICLE: Words =
    Words::new(&[], "to as for in on when if within um zum zur als für para como pour comme per come om");

/// "of", as in "código de verificación".
pub static OF: Words = Words::new(&[], "de di da do du del della des");

/// Conjunctions that list numbers.
pub static AND: Words = Words::new(&[], "and or und oder y o et ou e en of");

/// More conjunctions that end a label.
pub static BUT: Words = Words::new(&[&AND], "but aber pero mais ma mas maar");

/// Negations.
pub static NEGATION: Words = Words::new(&[], "not no never nicht kein keine non ne pas nunca nie");

/// The start of a phrase in "Your code for <phrase> <phrase> is N".
pub static PREPOSITION: Words = Words::new(
    &[],
    "
    for to on of at in with from by via using für zur zum zu mit bei von auf an im am vom beim über para
    de del con en por al pour du à au aux avec sur dans chez per di da su della voor met op van bij naar
",
);

/// What follows the preposition there; one to six other words come next.
pub static DETERMINER: Words = Words::new(
    &[],
    "
    the a an this that these those your my our his her its their der die das den dem des ein eine einen
    einem einer ihr ihre ihren ihrem ihrer dein deine mein unser el la los las un una tu su mi este esta
    le les une votre ton ce cet cette il lo gli tuo tua suo sua questo questa os as um uma seu teu het
    een uw je jouw
",
);

/// The start of a new clause inside a clause: a conjunction, a subject, a verb form or a negation.
pub static BREAK: Words = Words::new(
    &[],
    "
    and or but nor so if then because while when where that which who whose what why how it they we you
    i he she is are was were be been will would can could may might must shall should has have had does
    do did not no never und oder aber wenn weil dass ob ist sind war wird wurde kann muss nicht kein y o
    pero si cuando que porque es son está et ou mais quand est sont ne pas e ma se quando che è sono non
    mas é são não of maar als dat zijn niet
",
);

/// Words of an opt-out line: "Reply STOP to 89203".
pub static OPT_OUT: Words =
    Words::new(&[], "stop help end quit cancel unsubscribe stopall info baja alto ayuda arret arrêt aide");

/// "to", before the number of an opt-out line.
pub static TO: Words = Words::new(&[], "to an au al a");

/// Words before the time when a code ends: "Expires at 1845".
pub static EXPIRY: Words =
    Words::new(&[], "expires expire expiring expired valid gültig caduca expira vence scade verloopt");

/// "at", before such a time.
pub static UNTIL: Words = Words::new(&[], "at until till by um bis");

/// After a small number, these make it a time or a size: "10 minutes", "6 digits".
pub static UNITS: Words = Words::new(
    &[],
    "
    minutes minute min mins hours hour hrs hr seconds second secs sec days day digits digit characters
    chars minuten stunden stunde sekunden tage tag ziffern stellen minutos minuto horas hora segundos
    días día dígitos heures heure secondes jours jour chiffres minuti ore ora secondi giorni cifre dias
    uur uren seconden dagen cijfers times attempts mal veces fois volte vezes keer
",
);

/// The closed word classes: articles, pronouns, prepositions, conjunctions, auxiliaries and common adverbs.
/// They also hold every function word above.
pub static CLOSED: Words = Words::new(
    &[&FUNCTION, &COPULA, &PREPOSITION, &DETERMINER, &BREAK, &AND, &NEGATION, &PARTICLE, &WITH, &OF],
    "
    a an the this that these those my your yours his her hers its our ours their theirs me you him us
    them i we he she it they myself yourself itself themselves someone anyone everyone nobody anybody
    everybody something anything everything nothing is are was were be been being am do does did done
    doing have has had having will would shall should can could may might must isn't aren't wasn't
    weren't don't doesn't didn't won't wouldn't can't cannot couldn't shouldn't hasn't haven't it's
    that's you're we're we'll you'll i'm let's not no never none neither nor and or but if then else so
    because as while when where whether than though although unless until till since once before after
    of in on at by for from to into onto with without within via per over under above below between
    among across around about against through during toward towards upon off out up down near here there
    now today tonight tomorrow soon later again always already also just only even still yet too very
    much more most less least quite really ever often anywhere anytime all any both each every few many
    some several other others another such same own next last first second new old please thanks thank
    hello hi hey dear sorry yes ok okay who whom whose which what why how one two three four five six
    seven eight nine ten fifteen twenty thirty sixty der die das den dem des ein eine einen einem einer
    eines ihr ihre ihren ihrem ihrer dein deine deinen mein meine unser unsere euer sie er wir ich du
    man sich ihnen uns dich dir mich mir ist sind war waren sein wird werden wurde wurden hat haben
    hatte kann können konnte muss müssen soll sollen darf dürfen wollen lautet nicht kein keine keinen
    keinem nie niemals niemand niemandem niemanden nichts und oder aber wenn dann weil als wie dass ob
    falls bis seit bevor nachdem sobald von auf bei für mit ohne nach zu zum zur aus über unter vor
    hinter zwischen durch gegen um innerhalb im vom beim hier dort jetzt heute bald später wieder immer
    schon auch nur noch sehr mehr bitte danke hallo ab el la los las un una unos unas tu su mi sus tus
    nuestro este esta estos estas ese esa esto eso yo tú usted él ella nosotros se lo le te nos es son
    era fue ser está están estar ha han hay puede pueden debe deben será nunca nadie nada ni y o pero si
    cuando porque como que mientras hasta desde antes después de en al del con sin para por sobre entre
    hacia durante aquí ahora hoy pronto siempre ya también solo sólo muy más favor gracias hola les une
    ton ta tes votre vos mon ma notre ce cet cette ces je il elle nous vous ils elles est sont était
    sera être ont peut peuvent doit doivent ne pas jamais personne rien et ou mais quand parce comme
    pendant jusqu depuis avant après à au aux dans sur sous avec sans pour par chez vers ici maintenant
    bientôt toujours déjà aussi seulement très plus merci bonjour gli uno tuo tua suo sua mio nostro
    questo questa io lei lui noi voi è sono sarà essere hanno può possono deve devono non mai nessuno
    niente né e perché che mentre fino da prima dopo di tra fra senza qui ora oggi presto sempre già
    anche molto più grazie ciao os uma seu teu meu nosso isso isto eu você ele nós são estão tem têm
    pode podem devem não ninguém nem mas enquanto até depois em na com sem aqui agora hoje só muito
    obrigado olá het een uw jouw mijn onze dit dat deze ik u hij zij wij ze zijn wordt worden heeft
    hebben kunnen moet moeten zal niet geen nooit niets maar dan omdat tot sinds voor van op aan met
    zonder naar uit onder tussen door om binnen nu vandaag altijd ook alleen nog zeer meer bedankt like
    unlike
",
);

/// What texts say about a code without giving it there: "valid", "expires", "share".
pub static SAID: Words = Words::new(
    &[],
    "
    valid invalid required needed necessary ready expired incorrect wrong correct right confidential
    secret private personal unique safe secure important sensitive active inactive available unavailable
    usable used unused sent generated requested entered provided received shown displayed listed given
    attached enclosed following follows temporary permanent single multiple good bad free true false
    different able unable sure certain long short case strictly highly absolutely completely currently
    immediately automatically shortly directly successfully securely publicly online verification
    verified security login access confirmation authentication authorization time expire share give tell
    disclose reveal provide send receive request get take make need want keep ignore delete call contact
    reply text message verify confirm sign log continue complete finish reset change update create set
    add remove check try see look come go work last remain stay arrive help allow let protect authorize
    authorise authenticate unlock open link connect activate deactivate register apply approve decline
    deny cancel stop start begin end wait return show display appear contain include follow visit click
    tap press scan copy paste forward ask answer know think believe find read write save store pay
    charge transfer withdraw deposit book order ship deliver pick collect redeem claim join leave
    unsubscribe subscribe enter type input submit insert use gültig ungültig erforderlich nötig
    abgelaufen falsch richtig geheim vertraulich persönlich einmalig sicher wichtig aktiv läuft verfällt
    gilt weitergeben teilen eingeben verwenden nutzen benutzen senden erhalten bestätigen anmelden lang
    válido inválido requerido necesario caducado incorrecto correcto confidencial secreto único seguro
    importante caduca vence expira compartas compartir comparta ingresa usa utiliza valable valide
    invalide requis nécessaire expiré confidentiel personnel sûr partagez partager utilisez saisissez
    valido invalido richiesto necessario scaduto errato corretto riservato segreto personale unico
    sicuro scade condividere obrigatório necessário expirado incorreto correto pessoal compartilhe
    compartilhar insira digite geldig ongeldig vereist nodig verlopen onjuist juist vertrouwelijk
    persoonlijk uniek veilig belangrijk verloopt deel delen gebruik voer
",
);

/// The few of those words that also follow "password is".
pub static SAID_OF_SECRET: Words = Words::new(
    &[&UNITS],
    "
    valid invalid required needed expired expire expires expiring incorrect wrong changed reset updated
    set used entered shared safe secure confidential secret private personal temporary strictly case
    sensitive gültig ungültig erforderlich abgelaufen falsch geheim vertraulich confidencial secreto
    confidentiel riservato segreto vertrouwelijk
",
);
