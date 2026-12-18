// SPDX-License-Identifier: MIT
pragma solidity 0.8.20;

contract MedSecure {
    // Rôles des acteurs
    enum Role { Aucun, Patient, Medecin, Pharmacie, Laboratoire, Radiologie, Hopital, Assurance }

    // Structure d'un document médical
    struct Document {
        string titre;
        string contenu; // Contenu stocké directement — pour l'exercice uniquement
        address auteur;
        uint dateAjout;
    }

    // Structure d'un acteur
    struct Acteur {
        string nom;
        Role role;
        bool estVerifie;
    }

    // Structure du dossier médical
    struct DossierPatient {
        string nomPatient;
        address proprietaire;
        Document[] documents;
        mapping(address => bool) accesAutorise;
        address[] listeAutorisations; // Pour l'itération
    }

    // Propriétés du contrat
    address public administrateur;
    mapping(address => Acteur) public acteurs;
    mapping(address => DossierPatient) public dossiers;

    // Événements
    event DossierCree(address patient, string nom);
    event AccesAccorde(address patient, address professionnel, Role role);
    event AccesRetire(address patient, address professionnel);
    event DocumentAjoute(address patient, string titre, address auteur);
    event ActeurEnregistre(address compte, string nom, Role role);

    constructor() {
        administrateur = msg.sender;
    }

    // ==============================================
    //    ENREGISTREMENT DES ACTEURS
    // ==============================================

    function enregistrerActeur(address compte, string memory nom, Role role) public {
        acteurs[compte] = Acteur({
            nom: nom,
            role: role,
            estVerifie: true
        });
        emit ActeurEnregistre(compte, nom, role);
    }

    function modifierVerification(address compte, bool statut) public {
        acteurs[compte].estVerifie = statut;
    }

    // ==============================================
    //    CRÉATION ET GESTION DU DOSSIER
    // ==============================================

    function creerDossier(string memory nomPatient) public {
        DossierPatient storage d = dossiers[msg.sender];
        d.nomPatient = nomPatient;
        d.proprietaire = msg.sender;
        emit DossierCree(msg.sender, nomPatient);
    }

    function accorderAcces(address professionnel) public {
        DossierPatient storage d = dossiers[msg.sender];
        d.accesAutorise[professionnel] = true;
        d.listeAutorisations.push(professionnel);
        emit AccesAccorde(msg.sender, professionnel, acteurs[professionnel].role);
    }

    function retirerAcces(address professionnel) public {
        DossierPatient storage d = dossiers[msg.sender];
        d.accesAutorise[professionnel] = false;
        emit AccesRetire(msg.sender, professionnel);
    }

    // ==============================================
    //    AJOUT ET CONSULTATION DE DOCUMENTS
    // ==============================================

    function ajouterDocument(address patient, string memory titre, string memory contenu) public {
        DossierPatient storage d = dossiers[patient];
        d.documents.push(Document({
            titre: titre,
            contenu: contenu,
            auteur: msg.sender,
            dateAjout: block.timestamp
        }));
        emit DocumentAjoute(patient, titre, msg.sender);
    }

    function lireDocuments(address patient) public view returns (Document[] memory) {
        return dossiers[patient].documents;
    }

    function supprimerDocument(address patient, uint index) public {
        delete dossiers[patient].documents[index];
    }

    // ==============================================
    //    FONCTIONS D'ADMINISTRATION
    // ==============================================

    function transfererAdministration(address nouveauAdmin) public {
        administrateur = nouveauAdmin;
    }

    function supprimerDossier(address patient) public {
        delete dossiers[patient];
    }
}
