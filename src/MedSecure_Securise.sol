// SPDX-License-Identifier: MIT
pragma solidity 0.8.20;


/// @dev    

contract MedSecureSecurise {
    // =====================================================================
    //  TYPES
    // =====================================================================

    enum Role {
        Aucun,
        Patient,
        Medecin,
        Pharmacie,
        Laboratoire,
        Radiologie,
        Hopital,
        Assurance
    }

    /// @notice Spécification : « résultats, ordonnances ou rapports ».
    enum TypeDocument {
        Resultat,
        Ordonnance,
        Rapport
    }

    /// [F8] Plus aucun titre ni contenu en clair : le document (titre inclus) est chiffré
    /// hors-chaîne ; on ne conserve que sa référence et son empreinte.
    struct Document {
        TypeDocument typeDocument;
        string uriChiffre; // ex. "ipfs://bafy..." -> contenu chiffré AES-256-GCM
        bytes32 hashContenu; // SHA-256 du contenu chiffré : preuve d'intégrité
        address auteur;
        Role roleAuteur;
        uint256 dateAjout;
    }

    struct Acteur {
        string nom;
        Role role;
        bool estVerifie;
    }

    /// [F9] Historique des accès : qui a consulté le dossier et quand.
    struct TraceAcces {
        address acteur;
        Role role;
        uint256 horodatage;
    }

    struct DossierPatient {
        string profilChiffre; // [F8] référence vers le profil chiffré (plus de nom en clair)
        address proprietaire;
        bool existe; // [F9] empêche l'écrasement et les dossiers « fantômes »
        Document[] documents;
        mapping(address => bool) accesAutorise;
        address[] listeAutorisations;
        mapping(address => uint256) positionAutorisation; // [F9] index + 1 (0 = absent)
        TraceAcces[] historique;
    }

    // =====================================================================
    //  ÉTAT
    // =====================================================================

    address public administrateur;
    address public administrateurEnAttente; // [F7] transfert en deux étapes
    mapping(address => Acteur) public acteurs; // annuaire public des professionnels (pas de donnée patient)
    mapping(address => DossierPatient) private dossiers; // [F2] plus de getter public

    // =====================================================================
    //  ERREURS PERSONNALISÉES
    // =====================================================================

    error NonAdministrateur(address appelant);
    error NonAdministrateurEnAttente(address appelant);
    error AdresseNulle();
    error NomVide();
    error RoleInvalide(Role role);
    error ActeurDejaEnregistre(address compte);
    error ActeurNonEnregistre(address compte);
    error ActeurNonVerifie(address compte);
    error RoleNonHabilite(Role role);
    error DossierDejaExistant(address patient);
    error DossierInexistant(address patient);
    error AccesDejaAccorde(address professionnel);
    error AccesNonAccorde(address professionnel);
    error AccesNonAutorise(address patient, address appelant);
    error UriVide();
    error HashInvalide();
    error IndexInvalide(uint256 index);
    error SuppressionInterdite();
    error ConsultationNonJournalisee();

    // =====================================================================
    //  ÉVÉNEMENTS (indexés — F10) — aucune donnée médicale émise (F8)
    // =====================================================================

    event DossierCree(address indexed patient, uint256 horodatage);
    event AccesAccorde(address indexed patient, address indexed professionnel, Role role);
    event AccesRetire(address indexed patient, address indexed professionnel);
    event DocumentAjoute(
        address indexed patient,
        address indexed auteur,
        uint256 indexed index,
        TypeDocument typeDocument,
        bytes32 hashContenu
    );
    event DossierConsulte(address indexed patient, address indexed acteur, uint256 horodatage);
    event ActeurEnregistre(address indexed compte, string nom, Role role);
    event VerificationModifiee(address indexed compte, bool statut);
    event AdministrationProposee(address indexed administrateurActuel, address indexed candidat);
    event AdministrationTransferee(address indexed ancienAdministrateur, address indexed nouvelAdministrateur);

    // =====================================================================
    //  MODIFICATEURS (RBAC)
    // =====================================================================

    /// [F1][F6][F7] Fonctions d'administration réservées à l'administrateur.
    modifier seulementAdmin() {
        if (msg.sender != administrateur) revert NonAdministrateur(msg.sender);
        _;
    }

    /// [F9] L'appelant doit posséder un dossier existant (il agit sur SON dossier).
    modifier seulementPatientExistant() {
        if (!dossiers[msg.sender].existe) revert DossierInexistant(msg.sender);
        _;
    }

    /// [F9] Le dossier ciblé doit exister.
    modifier dossierExistant(address patient) {
        if (!dossiers[patient].existe) revert DossierInexistant(patient);
        _;
    }

    /// [F1][F3][F6] L'appelant doit être un professionnel de santé enregistré ET vérifié.
    modifier seulementActeurVerifie() {
        Acteur storage a = acteurs[msg.sender];
        if (!_estProfessionnel(a.role)) revert ActeurNonEnregistre(msg.sender);
        if (!a.estVerifie) revert ActeurNonVerifie(msg.sender);
        _;
    }

    /// [F2][F3] L'appelant doit avoir été autorisé par le patient.
    modifier seulementAutorise(address patient) {
        if (!dossiers[patient].accesAutorise[msg.sender]) revert AccesNonAutorise(patient, msg.sender);
        _;
    }

    constructor() {
        administrateur = msg.sender;
        emit AdministrationTransferee(address(0), msg.sender);
    }

    // =====================================================================
    //  ENREGISTREMENT ET VÉRIFICATION DES ACTEURS
    // =====================================================================

    /// @notice [F1][F10] Seul l'administrateur enregistre un professionnel de santé.
    ///         Le compte est créé NON vérifié : la vérification est une étape distincte
    ///         (contrôle hors-chaîne du diplôme / de l'agrément), puis modifierVerification.
    function enregistrerActeur(address compte, string calldata nom, Role role) external seulementAdmin {
        if (compte == address(0)) revert AdresseNulle();
        if (bytes(nom).length == 0) revert NomVide();
        if (!_estProfessionnel(role)) revert RoleInvalide(role);
        if (acteurs[compte].role != Role.Aucun) revert ActeurDejaEnregistre(compte); // pas d'écrasement
        acteurs[compte] = Acteur({nom: nom, role: role, estVerifie: false});
        emit ActeurEnregistre(compte, nom, role);
    }

    /// @notice [F6] Seul l'administrateur vérifie ou suspend un professionnel enregistré.
    function modifierVerification(address compte, bool statut) external seulementAdmin {
        if (acteurs[compte].role == Role.Aucun) revert ActeurNonEnregistre(compte);
        acteurs[compte].estVerifie = statut;
        emit VerificationModifiee(compte, statut);
    }

    // =====================================================================
    //  CRÉATION ET GESTION DU DOSSIER (le patient est l'unique propriétaire)
    // =====================================================================

    /// @notice [F9] Création unique du dossier : impossible d'écraser un dossier existant.
    /// @param profilChiffre référence (CID IPFS) vers le profil patient chiffré [F8]
    function creerDossier(string calldata profilChiffre) external {
        DossierPatient storage d = dossiers[msg.sender];
        if (d.existe) revert DossierDejaExistant(msg.sender);
        if (bytes(profilChiffre).length == 0) revert NomVide();
        d.profilChiffre = profilChiffre;
        d.proprietaire = msg.sender;
        d.existe = true;
        emit DossierCree(msg.sender, block.timestamp);
    }

    /// @notice [F9] Le patient accorde l'accès à un professionnel ENREGISTRÉ et VÉRIFIÉ,
    ///         sans doublon dans la liste.
    function accorderAcces(address professionnel) external seulementPatientExistant {
        if (professionnel == address(0)) revert AdresseNulle();
        Acteur storage a = acteurs[professionnel];
        if (!_estProfessionnel(a.role)) revert ActeurNonEnregistre(professionnel);
        if (!a.estVerifie) revert ActeurNonVerifie(professionnel);

        DossierPatient storage d = dossiers[msg.sender];
        if (d.accesAutorise[professionnel]) revert AccesDejaAccorde(professionnel);
        d.accesAutorise[professionnel] = true;
        d.listeAutorisations.push(professionnel);
        d.positionAutorisation[professionnel] = d.listeAutorisations.length;
        emit AccesAccorde(msg.sender, professionnel, a.role);
    }

    /// @notice [F9] Révocation propre : retrait du mapping ET de la liste (swap & pop, O(1)).
    function retirerAcces(address professionnel) external seulementPatientExistant {
        DossierPatient storage d = dossiers[msg.sender];
        if (!d.accesAutorise[professionnel]) revert AccesNonAccorde(professionnel);
        d.accesAutorise[professionnel] = false;

        uint256 idx = d.positionAutorisation[professionnel] - 1;
        uint256 dernier = d.listeAutorisations.length - 1;
        if (idx != dernier) {
            address deplace = d.listeAutorisations[dernier];
            d.listeAutorisations[idx] = deplace;
            d.positionAutorisation[deplace] = idx + 1;
        }
        d.listeAutorisations.pop();
        delete d.positionAutorisation[professionnel];
        emit AccesRetire(msg.sender, professionnel);
    }

    /// @notice Le patient consulte la liste de ses autorisations actives.
    function consulterAutorisations() external view seulementPatientExistant returns (address[] memory) {
        return dossiers[msg.sender].listeAutorisations;
    }

    // =====================================================================
    //  AJOUT ET CONSULTATION DE DOCUMENTS
    // =====================================================================

    /// @notice [F3][F8] Seul un professionnel vérifié, autorisé par le patient et habilité à
    ///         produire des documents (médecin, pharmacie, laboratoire, radiologie, hôpital)
    ///         peut déposer un document. Seules la référence chiffrée et l'empreinte sont stockées.
    function ajouterDocument(
        address patient,
        TypeDocument typeDocument,
        string calldata uriChiffre,
        bytes32 hashContenu
    ) external dossierExistant(patient) seulementActeurVerifie seulementAutorise(patient) {
        Role role = acteurs[msg.sender].role;
        if (!_peutDeposer(role)) revert RoleNonHabilite(role);
        if (bytes(uriChiffre).length == 0) revert UriVide();
        if (hashContenu == bytes32(0)) revert HashInvalide();

        DossierPatient storage d = dossiers[patient];
        d.documents
            .push(
                Document({
                    typeDocument: typeDocument,
                    uriChiffre: uriChiffre,
                    hashContenu: hashContenu,
                    auteur: msg.sender,
                    roleAuteur: role,
                    dateAjout: block.timestamp
                })
            );
        emit DocumentAjoute(patient, msg.sender, d.documents.length - 1, typeDocument, hashContenu);
    }

    /// @notice [F2][F9] Lecture directe (view) réservée au PATIENT propriétaire.
    /// @dev    Un tiers non autorisé reçoit AccesNonAutorise ; un professionnel autorisé est
    ///         renvoyé vers consulterDossier afin que TOUTE consultation professionnelle soit
    ///         journalisée (une fonction view ne peut rien écrire). Rappel : le contrôle d'accès
    ///         d'une fonction view n'assure pas la confidentialité (le stockage est public) ;
    ///         c'est pourquoi seules des références CHIFFRÉES sont stockées (F8).
    function lireDocuments(address patient) external view dossierExistant(patient) returns (Document[] memory) {
        if (msg.sender != patient) {
            _verifierDroitLecture(patient); // intrus -> AccesNonAutorise / ActeurNonVerifie
            revert ConsultationNonJournalisee(); // professionnel autorisé -> consulterDossier
        }
        return dossiers[patient].documents;
    }

    /// @notice [F9] Consultation AUDITÉE : enregistre la trace (acteur, horodatage) dans
    ///         l'historique du patient et émet DossierConsulte.
    function consulterDossier(address patient) external dossierExistant(patient) returns (Document[] memory) {
        _verifierDroitLecture(patient);
        if (msg.sender != patient) {
            dossiers[patient].historique
                .push(TraceAcces({acteur: msg.sender, role: acteurs[msg.sender].role, horodatage: block.timestamp}));
            emit DossierConsulte(patient, msg.sender, block.timestamp);
        }
        return dossiers[patient].documents;
    }

    /// @notice [F9] Historique des accès : réservé au patient propriétaire.
    function consulterHistoriqueAcces() external view seulementPatientExistant returns (TraceAcces[] memory) {
        return dossiers[msg.sender].historique;
    }

    /// @notice Vérifie qu'un contenu chiffré récupéré hors-chaîne n'a pas été altéré (SHA-256).
    function verifierIntegrite(address patient, uint256 index, bytes calldata contenuChiffre)
        external
        view
        dossierExistant(patient)
        returns (bool)
    {
        _verifierDroitLecture(patient);
        DossierPatient storage d = dossiers[patient];
        if (index >= d.documents.length) revert IndexInvalide(index);
        return sha256(contenuChiffre) == d.documents[index].hashContenu;
    }

    // =====================================================================
    //  IMMUABILITÉ DU DOSSIER MÉDICAL (F4, F5)
    // =====================================================================

    /// @notice [F4] Les documents ne peuvent pas être supprimés après dépôt (traçabilité
    ///         médico-légale). Une erreur se corrige par un NOUVEAU document (rapport rectificatif).
    function supprimerDocument(address, uint256) external pure {
        revert SuppressionInterdite();
    }

    /// @notice [F5] Un dossier médical ne peut être effacé par personne (ni tiers, ni admin).
    ///         Le patient garde la maîtrise en révoquant les accès et en détruisant les clés
    ///         de déchiffrement hors-chaîne (effacement cryptographique).
    function supprimerDossier(address) external pure {
        revert SuppressionInterdite();
    }

    // =====================================================================
    //  ADMINISTRATION — TRANSFERT EN DEUX ÉTAPES (F7)
    // =====================================================================

    /// @notice Étape 1 : l'administrateur actuel propose un successeur (≠ address(0)).
    function proposerAdministration(address candidat) external seulementAdmin {
        if (candidat == address(0)) revert AdresseNulle();
        administrateurEnAttente = candidat;
        emit AdministrationProposee(administrateur, candidat);
    }

    /// @notice Étape 2 : le candidat accepte explicitement (prouve qu'il contrôle la clé).
    function accepterAdministration() external {
        if (msg.sender != administrateurEnAttente) revert NonAdministrateurEnAttente(msg.sender);
        emit AdministrationTransferee(administrateur, msg.sender);
        administrateur = msg.sender;
        administrateurEnAttente = address(0);
    }

    // =====================================================================
    //  FONCTIONS INTERNES
    // =====================================================================

    function _estProfessionnel(Role role) internal pure returns (bool) {
        return role != Role.Aucun && role != Role.Patient;
    }

    function _peutDeposer(Role role) internal pure returns (bool) {
        return role == Role.Medecin || role == Role.Pharmacie || role == Role.Laboratoire || role == Role.Radiologie
            || role == Role.Hopital;
    }

    function _verifierDroitLecture(address patient) internal view {
        if (msg.sender == patient) return;
        Acteur storage a = acteurs[msg.sender];
        if (!_estProfessionnel(a.role) || !dossiers[patient].accesAutorise[msg.sender]) {
            revert AccesNonAutorise(patient, msg.sender);
        }
        if (!a.estVerifie) revert ActeurNonVerifie(msg.sender);
    }
}
